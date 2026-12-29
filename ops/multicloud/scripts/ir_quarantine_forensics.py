#!/usr/bin/env python3
"""CLI executável de contenção/quarentena fail-closed, coleta forense e verificação SHA-256.

Contrato do pacote forense (bundle):
- ``incident-metadata.json``: metadados do incidente, alerta sanitizado e resultado de drill.
- ``quarantine-plan.json``: plano/manifesto de contenção (label ``arkhe.io/quarantine=true``,
  exclusão ``arkhe.io/quarantine != "true"`` nas políticas de permissão do chart ``arkhe-service``,
  remoção do seletor de ``Service`` via ``app.kubernetes.io/name-`` com preservação forense em
  ``arkhe.io/quarantined-app=<service>``, ``NetworkPolicy`` com ``ingress: []`` e ``egress: []``,
  ações estruturadas em ``containment_actions``, ou ``emergency.halt=true``).
- ``logs-redacted.log``: logs capturados/redigidos sem segredos ou tokens literais.
- ``process-socket-snapshot.json``: snapshot de processos e sockets (ou fixture em ``dry-run``).
- ``timeline.json``: linha do tempo UTC (``detected_at``, ``alerted_at``, ``contained_at``,
  ``mttd_seconds``, ``mttr_containment_seconds`` e teto do playbook).
- ``SHA256SUMS.json``: cadeia de custódia SHA-256 cobrindo todos os arquivos do bundle.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import ipaddress
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from datetime import UTC, datetime, timedelta
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any

_SCRIPTS_DIR = str(Path(__file__).resolve().parent)
if _SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, _SCRIPTS_DIR)

from strict_io import (  # noqa: E402
    StrictDuplicateKeyError,
    StrictInvalidRootError,
    StrictNonFiniteNumberError,
    StrictParseError,
    strict_json_load_object,
)

ROOT = Path(__file__).resolve().parents[3]
DEFAULT_RECOVERY_DRILL_SCRIPT = ROOT / "scripts/security_recovery_drill.py"
SCHEMA_VERSION = "1.0.0"
QUARANTINE_PLAN_SCHEMA_VERSION = "1.2.0"
SUPPORTED_QUARANTINE_PLAN_SCHEMA_VERSIONS: frozenset[str] = frozenset(
    {SCHEMA_VERSION, "1.1.0", QUARANTINE_PLAN_SCHEMA_VERSION}
)
QUARANTINE_LABEL_KEY = "arkhe.io/quarantine"
QUARANTINE_LABEL_VALUE = "true"
HOST_QUARANTINE_LABEL_KEY = "arkhe.io/host-quarantine"
HOST_QUARANTINE_LABEL_VALUE = "true"
HOST_QUARANTINE_TAINT_KEY = "arkhe.io/endpoint-quarantine"
HOST_QUARANTINE_TAINT_VALUE = "true:NoSchedule"
HOST_QUARANTINE_TAINT_EFFECT = "NoSchedule"
HOST_QUARANTINE_TAINT_SPEC = f"{HOST_QUARANTINE_TAINT_KEY}={HOST_QUARANTINE_TAINT_VALUE}"
HOST_QUARANTINE_CONTROL_PLANE_ENTITY = "kube-apiserver"
HOST_QUARANTINE_CONTROL_PLANE_PORT = "6443"
HOST_QUARANTINE_FORENSIC_NAMESPACE = "monitoring"
HOST_QUARANTINE_FORENSIC_PART_OF = "arkhe-forensics"
HOST_QUARANTINE_FORENSIC_PORTS: tuple[str, ...] = ("4317", "9090")
HOST_QUARANTINE_FORBIDDEN_EGRESS_ENTITIES: frozenset[str] = frozenset(
    {"all", "world", "cluster", "remote-node", "unmanaged"}
)
HOST_ISOLATION_ALERTNAMES: frozenset[str] = frozenset(
    {
        "ArkheSocFalcoPrivilegeEscalation",
        "ArkheSocFalcoSystemBinaryWrite",
        "ArkheSocFalcoExporterDown",
    }
)
HOST_ISOLATION_CATEGORIES: frozenset[str] = frozenset(
    {
        "persistence",
        "privilege-escalation",
        "telemetry-blindspot",
    }
)
SERVICE_SELECTOR_LABEL_KEY = "app.kubernetes.io/name"
QUARANTINED_APP_LABEL_KEY = "arkhe.io/quarantined-app"
HOST_ISOLATION_MISSING = "HOST_ISOLATION_MISSING"
HOST_ISOLATION_MISSING_CODE = HOST_ISOLATION_MISSING
HOST_ISOLATION_INVALID = "HOST_ISOLATION_INVALID"
HOST_ISOLATION_INVALID_CODE = HOST_ISOLATION_INVALID
HOST_NODE_NAME_INVALID = "HOST_NODE_NAME_INVALID"
HOST_NODE_NAME_INVALID_CODE = HOST_NODE_NAME_INVALID
SHA256SUMS_FILENAME = "SHA256SUMS.json"
AUDIT_ANCHOR_FS_H5_V1 = "FS -> H5 + V1"
MANDATORY_L5_ALERTNAMES: frozenset[str] = frozenset(
    {
        "ArkheSocIndicatorRemovalDetected",
        "ArkheSocAiEgressDlpExfiltrationDetected",
        "ArkheSocL10QuarantineActive",
    }
)
MANDATORY_L5_CATEGORIES: frozenset[str] = frozenset(
    {
        "defense_evasion",
        "ai-exfiltration",
        "l10-quarantine",
    }
)
VALID_TRIPWIRE_IDS: frozenset[str] = frozenset({"TW1", "TW2", "TW3", "TW4", "TW5"})
MANDATORY_L5_TRIPWIRES: frozenset[str] = frozenset({"TW4", "TW5"})
L5_TRACE_LEVEL_INVALID_CODE = "L5_TRACE_LEVEL_INVALID"
L5_AUDIT_ANCHOR_MISSING_CODE = "L5_AUDIT_ANCHOR_MISSING"
V1_H5_INTEGRITY_REQUIRED_CODE = "V1_H5_INTEGRITY_REQUIRED"
V1_H5_INTEGRITY_CHECK_INVALID_CODE = "V1_H5_INTEGRITY_CHECK_INVALID"
FORENSIC_NON_FINITE_NUMBER_CODE = "FORENSIC_NON_FINITE_NUMBER"
FORENSIC_DUPLICATE_JSON_KEY_CODE = "FORENSIC_DUPLICATE_JSON_KEY"
FORENSIC_UNKNOWN_FIELD_CODE = "FORENSIC_UNKNOWN_FIELD"
INVALID_TRIPWIRE_CODE = "INVALID_TRIPWIRE"
TRIPWIRE_MISMATCH_CODE = "TRIPWIRE_MISMATCH"
NO_FIRING_ALERTS_CODE = "NO_FIRING_ALERTS"
NO_FIRING_ALERTS_ERROR_CODE = NO_FIRING_ALERTS_CODE
TIMELINE_CEILING_INFLATED_CODE = "TIMELINE_CEILING_INFLATED"
MTTR_CEILING_INFLATED_CODE = TIMELINE_CEILING_INFLATED_CODE
TIMELINE_SEVERITY_MISMATCH_CODE = "TIMELINE_SEVERITY_MISMATCH"
L5_SEVERITY_FLOOR_VIOLATION_CODE = "L5_SEVERITY_FLOOR_VIOLATION"
ADDITIONAL_TARGET_INVALID_CODE = "ADDITIONAL_TARGET_INVALID"
ADDITIONAL_TARGETS_MISSING_CODE = "ADDITIONAL_TARGETS_MISSING"
QUARANTINE_SCHEMA_VERSION_INVALID_CODE = "QUARANTINE_SCHEMA_VERSION_INVALID"
BUNDLE_PATH_TRAVERSAL_CODE = "BUNDLE_PATH_TRAVERSAL"
BUNDLE_SYMLINK_FORBIDDEN_CODE = "BUNDLE_SYMLINK_FORBIDDEN"
INCIDENT_METADATA_ALERT_MISSING_CODE = "INCIDENT_METADATA_ALERT_MISSING"
MULTI_TARGET_COUNT_MISMATCH_CODE = "MULTI_TARGET_COUNT_MISMATCH"
QUARANTINE_TARGET_MISMATCH_CODE = "QUARANTINE_TARGET_MISMATCH"
RECOVERY_DRILL_INVALID_CODE = "RECOVERY_DRILL_INVALID"
PROCESS_SOCKET_SNAPSHOT_INVALID_CODE = "PROCESS_SOCKET_SNAPSHOT_INVALID"
QUARANTINE_NETPOL_SELECTOR_INVALID_CODE = "QUARANTINE_NETPOL_SELECTOR_INVALID"
QUARANTINE_NETPOL_NAMESPACE_MISMATCH_CODE = "QUARANTINE_NETPOL_NAMESPACE_MISMATCH"
QUARANTINE_NETPOL_NAME_INVALID_CODE = "QUARANTINE_NETPOL_NAME_INVALID"
HOST_ISOLATION_NODE_MISMATCH_CODE = "HOST_ISOLATION_NODE_MISMATCH"
HOST_NETPOL_MISSING_CODE = "HOST_NETPOL_MISSING"
HOST_NETPOL_INVALID_CODE = "HOST_NETPOL_INVALID"
HOST_NETPOL_NODE_SELECTOR_INVALID_CODE = "HOST_NETPOL_NODE_SELECTOR_INVALID"
HOST_NETPOL_INGRESS_NOT_DENY_ALL_CODE = "HOST_NETPOL_INGRESS_NOT_DENY_ALL"
HOST_NETPOL_CONTROL_PLANE_MISSING_CODE = "HOST_NETPOL_CONTROL_PLANE_MISSING"
HOST_NETPOL_EGRESS_OVERPERMISSIVE_CODE = "HOST_NETPOL_EGRESS_OVERPERMISSIVE"
QUARANTINE_LABEL_PATCH_TARGET_MISMATCH_CODE = "QUARANTINE_LABEL_PATCH_TARGET_MISMATCH"
RUNTIME_HALT_SESSION_REVOCATION_INVALID_CODE = "RUNTIME_HALT_SESSION_REVOCATION_INVALID"
RUNTIME_SESSION_REVOCATION_ACTION = "revoke_all_active_sessions"
TENANT_CONTAINMENT_ACTIONS_INVALID_CODE = "TENANT_CONTAINMENT_ACTIONS_INVALID"
TENANT_CONTAINMENT_ACTIONS_MISSING_CODE = "TENANT_CONTAINMENT_ACTIONS_MISSING"
RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE = "RUNTIME_HALT_TARGET_INSTANCE_MISMATCH"
RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME_CODE = "RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME"
REQUIRED_TENANT_CONTAINMENT_ACTIONS: frozenset[str] = frozenset(
    {
        "enforce_tenant_trace_throttle_l2",
        "revoke_tenant_credentials_l3",
    }
)
FORENSIC_MODE_MISMATCH_CODE = "FORENSIC_MODE_MISMATCH"
TIMELINE_SLA_FLAG_MISMATCH_CODE = "TIMELINE_SLA_FLAG_MISMATCH"
MANDATORY_L5_SEVERITIES: frozenset[str] = frozenset({"critical", "high", "sev-1", "p0"})
CANONICAL_JSON_PROFILE = "F0.1:UTF-8->NFC->RFC8785-JCS"

VALID_TRACE_LEVELS: frozenset[str] = frozenset({"L2", "L3", "L4", "L5"})
TENANT_NON_L5_TRACE_LEVELS: frozenset[str] = frozenset({"L2", "L3"})
V1_H5_INTEGRITY_TARGETS: tuple[str, ...] = ("V1", "H5")
V1_H5_INTEGRITY_CHECK_REQUIRED_FIELDS: tuple[str, ...] = (
    "required",
    "targets",
    "preserve_before_termination",
)
V1_H5_INTEGRITY_CHECK_ALLOWED_KEYS: frozenset[str] = frozenset(
    V1_H5_INTEGRITY_CHECK_REQUIRED_FIELDS
)
INCIDENT_METADATA_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "incident_id",
        "mode",
        "preserve_evidence_before_termination",
        "alert",
        "firing_alerts_count",
        "resolved_alerts_ignored",
        "suppressed_alerts_count",
        "secondary_alertnames",
        "playbook_containment_ceiling_seconds",
        "playbook_mttr_ceiling_seconds",
        "recovery_drill",
        "additional_alerts",
    }
)
RECOVERY_DRILL_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "at",
        "scope",
        "sqliteBackupRestore",
        "integrityCheck",
        "syntheticCredentialReplacement",
        "backupSha256",
    }
)
ALERT_META_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "alertname",
        "severity",
        "severity_level",
        "category",
        "target_scope",
        "instance",
        "tenant_id",
        "k8s_ns_name",
        "k8s_pod_name",
        "k8s_node_name",
        "node",
        "startsAt",
        "summary",
        "description",
        "decision",
        "tripwire",
    }
)
QUARANTINE_PLAN_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "mode",
        "target_scope",
        "applied",
        "target",
        "tripwire",
        "destructive_actions_prohibited",
        "label_patch",
        "network_policy",
        "host_isolation",
        "host_network_policy",
        "commands",
        "containment_actions",
        "runtime_halt",
        "tenant_containment",
        "additional_targets",
        "trace_level",
        "audit_anchor",
        "v1_h5_integrity_check",
    }
)
QUARANTINE_PLAN_ADDITIONAL_TARGET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "alertname",
        "severity",
        "severity_level",
        "category",
        "tripwire",
        "target_scope",
        "applied",
        "target",
        "label_patch",
        "network_policy",
        "host_isolation",
        "host_network_policy",
        "commands",
        "containment_actions",
        "runtime_halt",
        "tenant_containment",
        "trace_level",
        "audit_anchor",
        "v1_h5_integrity_check",
    }
)
QUARANTINE_TARGET_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "scope",
        "namespace",
        "pod",
        "node_name",
        "node",
        "instance",
        "tenant_id",
    }
)
HOST_ISOLATION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "node_name",
        "cordon_command",
        "taint_command",
        "taint",
        "preserve_forensics_before_drain",
        "applied",
        "required",
        "node",
        "cordon",
        "host_firewall_policy_name",
        "preserve_control_plane",
        "preserve_forensic_collection",
        "fail_closed",
        "commands",
    }
)
QUARANTINE_HOST_ISOLATION_ALLOWED_KEYS: frozenset[str] = HOST_ISOLATION_ALLOWED_KEYS
QUARANTINE_CONTAINMENT_ACTION_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "action",
        "tenant_id",
        "trace_level",
        "effective_trace_level",
        "fail_closed",
        "audit_anchor",
        "target_instance",
        "setting",
        "cg7_loopback_only",
        "policy_name",
        "command",
        "label",
        "removed_label",
        "quarantined_app_label",
        "node",
        "node_name",
        "taint",
        "preserve_forensics_before_drain",
    }
)
QUARANTINE_HOST_NETPOL_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "apiVersion",
        "kind",
        "metadata",
        "spec",
    }
)
QUARANTINE_HOST_NETPOL_METADATA_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "labels",
        "annotations",
    }
)
QUARANTINE_HOST_NETPOL_SPEC_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "description",
        "nodeSelector",
        "ingress",
        "egress",
    }
)
QUARANTINE_HOST_NETPOL_NODE_SELECTOR_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "matchLabels",
    }
)
QUARANTINE_NETWORK_POLICY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "apiVersion",
        "kind",
        "metadata",
        "spec",
    }
)
QUARANTINE_NETWORK_POLICY_METADATA_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "namespace",
        "labels",
        "annotations",
    }
)
QUARANTINE_NETWORK_POLICY_SPEC_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "podSelector",
        "policyTypes",
        "ingress",
        "egress",
    }
)
QUARANTINE_NETWORK_POLICY_POD_SELECTOR_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "matchLabels",
    }
)
PROCESS_SOCKET_SNAPSHOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "source",
        "captured_at",
        "target",
        "host_pid",
        "processes",
        "sockets",
    }
)
PROCESS_SOCKET_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "pid",
        "user",
        "cmdline",
    }
)
SOCKET_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "proto",
        "local",
        "remote",
        "state",
    }
)
QUARANTINE_LABEL_PATCH_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "metadata",
    }
)
QUARANTINE_LABEL_PATCH_METADATA_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "name",
        "namespace",
        "labels",
    }
)
QUARANTINE_RUNTIME_HALT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "emergency_halt",
        "planned_only",
        "trace_level",
        "audit_anchor",
        "v1_h5_integrity_check",
        "halt_file",
        "session_revocation_file",
        "session_revocation_action",
        "target_instance",
    }
)
QUARANTINE_TENANT_CONTAINMENT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "fail_closed",
        "planned_only",
        "tenant_id",
        "trace_level",
        "audit_anchor",
        "v1_h5_integrity_check",
        "containment_file",
        "session_revocation_file",
        "actions",
    }
)
TIMELINE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "detected_at",
        "alerted_at",
        "contained_at",
        "mttd_seconds",
        "mttr_containment_seconds",
        "playbook_containment_ceiling_seconds",
        "playbook_mttr_ceiling_seconds",
        "within_mttr_sla",
    }
)
SHA256SUMS_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "algorithm",
        "generated_at",
        "bundle_files",
        "manifest_digest_sha256",
    }
)
SHA256SUMS_ENTRY_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "sha256",
        "size_bytes",
    }
)
SHA256SUMS_FILE_ENTRY_ALLOWED_KEYS: frozenset[str] = SHA256SUMS_ENTRY_ALLOWED_KEYS

# Contrato fechado F0.1 — PB-IR-08 (Notificação Regulatória de Incidentes Graves / G-06 / EU AI Act Art. 55(1)(c))
SERIOUS_INCIDENT_NOTIFICATION_FILENAME = "serious_incident_notification.json"
SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_VERSION = "1.0.0"
SERIOUS_INCIDENT_PLAYBOOK_ID = "PB-IR-08"
NOTIFICATION_SLA_HOURS_MAX = 24
SERIOUS_INCIDENT_EPISTEMIC_STATUS = "TECHNICAL_EVIDENCE_ONLY"
SERIOUS_INCIDENT_LEGAL_CERTIFICATION_CLAIMED = False
SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_FIELDS: tuple[str, ...] = (
    "schema_version",
    "playbook_id",
    "incident_id",
    "detected_at_utc",
    "notification_sla_hours",
    "notification_deadline_utc",
    "triggered_criteria",
    "affected_digests",
    "containment_actions",
    "authority_targets",
    "downstream_notice_targets",
    "epistemic_status",
    "legal_certification_claimed",
)
SERIOUS_INCIDENT_NOTIFICATION_ALLOWED_KEYS: frozenset[str] = frozenset(
    SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_FIELDS
)
SERIOUS_INCIDENT_AFFECTED_DIGEST_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "artifact",
        "sha256",
    }
)
DEFAULT_SERIOUS_INCIDENT_AUTHORITY_TARGETS: tuple[str, ...] = (
    "AI Office (Comissão Europeia — EU AI Act Art. 55(1)(c))",
    "Autoridade Nacional Competente do Estado-Membro da UE",
    "ANPD e Controlador (quando houver incidente envolvendo dados pessoais sob LGPD)",
)
DEFAULT_SERIOUS_INCIDENT_DOWNSTREAM_TARGETS: tuple[str, ...] = (
    "GitHub Security Advisory (implantadores downstream)",
    "Canal contratual de notificação técnica de implantadores downstream",
)
SERIOUS_INCIDENT_NOTIFICATION_MISSING_CODE = "SERIOUS_INCIDENT_NOTIFICATION_MISSING"
SERIOUS_INCIDENT_FIELD_MISSING_CODE = "SERIOUS_INCIDENT_FIELD_MISSING"
SERIOUS_INCIDENT_FIELD_INVALID_CODE = "SERIOUS_INCIDENT_FIELD_INVALID"
SERIOUS_INCIDENT_SLA_EXCEEDED_CODE = "SERIOUS_INCIDENT_SLA_EXCEEDED"
SERIOUS_INCIDENT_EPISTEMIC_VIOLATION_CODE = "SERIOUS_INCIDENT_EPISTEMIC_VIOLATION"
SERIOUS_INCIDENT_PII_LEAK_DETECTED_CODE = "SERIOUS_INCIDENT_PII_LEAK_DETECTED"
SERIOUS_INCIDENT_DIGEST_MISMATCH_CODE = "SERIOUS_INCIDENT_DIGEST_MISMATCH"
_K8S_DNS1123_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
_K8S_NODE_RFC1123_RE = re.compile(
    r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?(\.[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?)*$"
)
_K8S_NODE_NAME_RE = _K8S_NODE_RFC1123_RE
_INSTANCE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_TENANT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class AlertTargetScope(str, Enum):
    """Escopo normalizado do alvo de um alerta SOC/IR (pod Kubernetes, host/nó, instância ou tenant)."""

    KUBERNETES_POD = "kubernetes_pod"
    HOST_ENDPOINT = "host_endpoint"
    RUNTIME_INSTANCE = "runtime_instance"
    TENANT = "tenant"


REQUIRED_BUNDLE_FILES: tuple[str, ...] = (
    "incident-metadata.json",
    "quarantine-plan.json",
    "logs-redacted.log",
    "process-socket-snapshot.json",
    "timeline.json",
)

DEFAULT_IR_PLAYBOOK_PATH = ROOT / "ops/runbooks/ir-playbooks.md"

PLAYBOOK_CONTAINMENT_CEILING_SECONDS: dict[str, float] = {
    "SEV-1": 300.0,
    "SEV-2": 900.0,
    "SEV-3": 1800.0,
}
# Alias preservado para retrocompatibilidade de importadores existentes.
PLAYBOOK_MTTR_CEILING_SECONDS: dict[str, float] = PLAYBOOK_CONTAINMENT_CEILING_SECONDS


def validate_playbook_containment_alignment(
    ir_playbook_path: Path = DEFAULT_IR_PLAYBOOK_PATH,
) -> list[str]:
    """Valida alinhamento entre PLAYBOOK_CONTAINMENT_CEILING_SECONDS e ops/runbooks/ir-playbooks.md."""
    if not ir_playbook_path.is_file():
        return [f"Playbook IR não encontrado: {ir_playbook_path}"]

    text = ir_playbook_path.read_text(encoding="utf-8")
    errors: list[str] = []
    if "Contenção Automática" not in text or "MTTR Completo" not in text:
        errors.append(
            "ops/runbooks/ir-playbooks.md deve distinguir explicitamente 'Contenção Automática' e 'MTTR Completo'."
        )

    for sev, ceiling_seconds in PLAYBOOK_CONTAINMENT_CEILING_SECONDS.items():
        minutes = int(ceiling_seconds // 60)
        secs = int(ceiling_seconds)
        row_pattern = re.compile(
            rf"^\|\s*\*\*{re.escape(sev)}\*\*\s*\|.*<=\s*{minutes}m.*{secs}s.*\|$",
            flags=re.MULTILINE,
        )
        if not row_pattern.search(text):
            errors.append(
                f"Tabela de SLAs em {ir_playbook_path.name} não declara contenção automática "
                f"de {sev} alinhada a <= {minutes}m ({secs}s)."
            )
    return errors


SEVERITY_TO_SEV_LEVEL: dict[str, str] = {
    "critical": "SEV-1",
    "sev-1": "SEV-1",
    "sev1": "SEV-1",
    "high": "SEV-1",
    "p0": "SEV-1",
    "warning": "SEV-2",
    "sev-2": "SEV-2",
    "sev2": "SEV-2",
    "medium": "SEV-2",
    "info": "SEV-3",
    "low": "SEV-3",
    "sev-3": "SEV-3",
    "sev3": "SEV-3",
}

_SEV_LEVEL_RANK: dict[str, int] = {
    "SEV-1": 1,
    "SEV-2": 2,
    "SEV-3": 3,
}


def _resolve_effective_severity_level(
    *,
    alertname: str,
    severity: str,
    category: str,
    tripwire: str = "",
) -> str:
    """Resolve o nível SEV efetivo com piso imutável SEV-1 para alertas TRACE L5 obrigatórios."""
    if (
        alertname in MANDATORY_L5_ALERTNAMES
        or category in MANDATORY_L5_CATEGORIES
        or tripwire.strip().upper() in MANDATORY_L5_TRIPWIRES
    ):
        return "SEV-1"
    return SEVERITY_TO_SEV_LEVEL.get(severity.strip().lower(), "SEV-1")


PROHIBITED_DESTRUCTIVE_COMMANDS: tuple[str, ...] = (
    "kubectl delete pod",
    "kubectl delete pods",
    "kubectl delete po",
)

_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            flags=re.MULTILINE,
        ),
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ),
    (
        "GITHUB_TOKEN",
        re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
    ),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"),
    ),
    (
        "BEARER_TOKEN",
        re.compile(
            r"(?i)\b(Bearer\s+)(?!\[REDACTED:[A-Z0-9_]+\])([A-Za-z0-9._~+/=-]{8,})",
        ),
    ),
    (
        "DB_CREDENTIAL_URI",
        re.compile(
            r"(?i)\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^:/\s@]+:)"
            r"(?!\[REDACTED:[A-Z0-9_]+\])([^@\s\"']+)(@)",
        ),
    ),
    (
        "GENERIC_SECRET_ASSIGNMENT",
        re.compile(
            r"(?i)(\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|"
            r"refresh[_-]?token|auth[_-]?token|private[_-]?key|session[_-]?token|bearer[_-]?token|"
            r"database[_-]?password)\b\s*[:=]\s*[\"']?)"
            r"(?!\[REDACTED:[A-Z0-9_]+\])([^\s\"',;}{]{4,})([\"']?)",
        ),
    ),
)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

_PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "EMAIL_ADDRESS",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    ),
    (
        "BR_CPF",
        re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
    ),
    (
        "US_SSN",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "PHONE_NUMBER",
        re.compile(
            r"(?<!\w)(?:\+\d{1,3}[\s.-]?)(?:\(\d{2,3}\)[\s.-]?|\d{2}[\s.-]?)\d{4,5}[\s.-]?\d{4}\b"
        ),
    ),
)


@dataclasses.dataclass(frozen=True)
class AlertContext:
    """Contrato normalizado de alerta compatível com Alertmanager e soc-security-rules.yml."""

    alertname: str
    severity: str
    severity_level: str
    category: str
    k8s_ns_name: str
    k8s_pod_name: str
    starts_at: str
    summary: str = ""
    description: str = ""
    target_scope: AlertTargetScope = AlertTargetScope.KUBERNETES_POD
    instance: str = ""
    decision: str = ""
    tenant_id: str = ""
    tripwire: str = ""
    k8s_node_name: str = ""
    firing_alerts_count: int = 1
    resolved_alerts_ignored: int = 0
    suppressed_alerts_count: int = 0
    secondary_alertnames: tuple[str, ...] = ()

    @property
    def node(self) -> str:
        """Alias para ``k8s_node_name`` preservado para compatibilidade do contrato CCNP."""
        return self.k8s_node_name

    @property
    def requires_l5(self) -> bool:
        """Indica se o alerta exige contenção obrigatória TRACE L5."""
        return (
            self.category in MANDATORY_L5_CATEGORIES
            or self.alertname in MANDATORY_L5_ALERTNAMES
            or self.tripwire.strip().upper() in MANDATORY_L5_TRIPWIRES
        )

    def to_dict(self) -> dict[str, Any]:
        effective_severity = self.severity
        if self.requires_l5 and effective_severity.strip().lower() not in MANDATORY_L5_SEVERITIES:
            effective_severity = "critical"
        payload: dict[str, Any] = {
            "alertname": self.alertname,
            "severity": effective_severity,
            "severity_level": self.severity_level,
            "category": self.category,
            "target_scope": self.target_scope.value,
            "instance": self.instance,
            "tenant_id": self.tenant_id,
            "k8s_ns_name": self.k8s_ns_name,
            "k8s_pod_name": self.k8s_pod_name,
            "startsAt": self.starts_at,
            "summary": self.summary,
            "description": self.description,
        }
        if self.decision:
            payload["decision"] = self.decision
        if self.tripwire:
            payload["tripwire"] = self.tripwire
        if self.k8s_node_name:
            payload["k8s_node_name"] = self.k8s_node_name
            payload["node"] = self.k8s_node_name
        return payload


@dataclasses.dataclass(frozen=True)
class TimelineMetrics:
    """Contrato de linha do tempo UTC e métricas determinísticas de MTTD/MTTR."""

    detected_at: str
    alerted_at: str
    contained_at: str
    mttd_seconds: float
    mttr_containment_seconds: float
    playbook_mttr_ceiling_seconds: float
    within_mttr_sla: bool
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "detected_at": self.detected_at,
            "alerted_at": self.alerted_at,
            "contained_at": self.contained_at,
            "mttd_seconds": self.mttd_seconds,
            "mttr_containment_seconds": self.mttr_containment_seconds,
            "playbook_containment_ceiling_seconds": self.playbook_mttr_ceiling_seconds,
            "playbook_mttr_ceiling_seconds": self.playbook_mttr_ceiling_seconds,
            "within_mttr_sla": self.within_mttr_sla,
        }


@dataclasses.dataclass(frozen=True)
class VerificationFinding:
    """Achado estruturado de falha na verificação fail-closed do bundle forense."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "path": self.path, "message": self.message}


@dataclasses.dataclass(frozen=True)
class VerificationResult:
    """Resultado consolidado da verificação fail-closed do bundle forense."""

    ok: bool
    bundle_dir: str
    verified_files: int
    findings: tuple[VerificationFinding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "bundle_dir": self.bundle_dir,
            "verified_files": self.verified_files,
            "findings": [finding.to_dict() for finding in self.findings],
        }


def parse_utc_timestamp(value: str) -> datetime:
    """Converte string ISO-8601 UTC em ``datetime`` timezone-aware (fail-closed)."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp UTC ausente ou vazio.")
    normalized = value.strip()
    if normalized.endswith("Z"):
        normalized = normalized[:-1] + "+00:00"
    parsed = datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        raise ValueError(f"Timestamp '{value}' deve incluir fuso horário UTC explícito.")
    return parsed.astimezone(UTC)


def format_utc_timestamp(dt: datetime) -> str:
    """Formata ``datetime`` em ISO-8601 UTC com sufixo ``Z``."""
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


def redact_secrets(text: str) -> str:
    """Remove segredos e credenciais literais preservando rastreabilidade forense."""
    sanitized = text
    for kind, pattern in _SECRET_PATTERNS:
        if kind in {"PEM_PRIVATE_KEY", "AWS_ACCESS_KEY", "GITHUB_TOKEN", "JWT_TOKEN"}:
            sanitized = pattern.sub(f"[REDACTED:{kind}]", sanitized)
        elif kind == "BEARER_TOKEN":
            sanitized = pattern.sub(rf"\1[REDACTED:{kind}]", sanitized)
        elif kind == "DB_CREDENTIAL_URI":
            sanitized = pattern.sub(rf"\1[REDACTED:{kind}]\3", sanitized)
        elif kind == "GENERIC_SECRET_ASSIGNMENT":
            sanitized = pattern.sub(rf"\1[REDACTED:{kind}]\3", sanitized)
    return sanitized


def sanitize_structure(value: Any) -> Any:
    """Aplica ``redact_secrets`` recursivamente sobre estruturas JSON."""
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [sanitize_structure(item) for item in value]
    if isinstance(value, dict):
        return {str(k): sanitize_structure(v) for k, v in value.items()}
    return value


def find_leaked_secrets(text: str) -> list[str]:
    """Detecta tipos de segredos literais ainda presentes em texto."""
    leaked: list[str] = []
    for kind, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            leaked.append(kind)
    return leaked


def redact_pii(text: str) -> str:
    """Remove identificadores pessoais (PII) literais em pacotes externos de notificação."""
    sanitized = text
    for kind, pattern in _PII_PATTERNS:
        sanitized = pattern.sub(f"[REDACTED:PII_{kind}]", sanitized)
    return sanitized


def find_leaked_pii(text: str) -> list[str]:
    """Detecta tipos de PII literais ainda presentes em texto."""
    leaked: list[str] = []
    for kind, pattern in _PII_PATTERNS:
        if pattern.search(text):
            leaked.append(kind)
    return leaked


def sanitize_notification_structure(value: Any) -> Any:
    """Aplica redação de segredos e PII recursivamente sobre estruturas JSON de notificação."""
    if isinstance(value, str):
        return redact_pii(redact_secrets(value))
    if isinstance(value, list):
        return [sanitize_notification_structure(item) for item in value]
    if isinstance(value, dict):
        return {str(k): sanitize_notification_structure(v) for k, v in value.items()}
    return value


def compute_file_sha256(path: Path) -> str:
    """Calcula o resumo SHA-256 em hexadecimal minúsculo de um arquivo."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _normalize_nfc(value: Any) -> Any:
    """Normaliza recursivamente strings (chaves e valores) em NFC conforme contrato F0.1."""
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, list):
        return [_normalize_nfc(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_normalize_nfc(item) for item in value)
    if isinstance(value, dict):
        normalized: dict[Any, Any] = {}
        for key, item in value.items():
            norm_key = unicodedata.normalize("NFC", key) if isinstance(key, str) else key
            if norm_key in normalized:
                raise StrictDuplicateKeyError(
                    f"Chave JSON duplicada após normalização NFC: {norm_key!r}."
                )
            normalized[norm_key] = _normalize_nfc(item)
        return normalized
    return value


def _canonical_json_bytes(payload: Any) -> bytes:
    """Serializa payload em bytes determinísticos F0.1 (UTF-8 -> NFC -> RFC 8785 JCS)."""
    normalized = _normalize_nfc(payload)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _resolve_bundle_member_path(
    bundle_dir: Path,
    rel_path: str,
    *,
    findings: list[VerificationFinding] | None = None,
) -> Path | None:
    """Resolve um membro do bundle com confinamento estrito e bloqueio de symlinks (fail-closed)."""
    if (
        not isinstance(rel_path, str)
        or not rel_path
        or rel_path != rel_path.strip()
        or "\x00" in rel_path
        or "\\" in rel_path
        or _WINDOWS_DRIVE_RE.match(rel_path) is not None
    ):
        if findings is not None:
            findings.append(
                VerificationFinding(
                    code=BUNDLE_PATH_TRAVERSAL_CODE,
                    path=str(rel_path),
                    message=(
                        f"Caminho inválido ou fora do confinamento do bundle em SHA256SUMS.json: "
                        f"{rel_path!r}."
                    ),
                )
            )
        return None

    posix_path = PurePosixPath(rel_path)
    raw_segments = rel_path.split("/")
    if (
        posix_path.is_absolute()
        or not posix_path.parts
        or any(seg in {"", ".", ".."} for seg in raw_segments)
    ):
        if findings is not None:
            findings.append(
                VerificationFinding(
                    code=BUNDLE_PATH_TRAVERSAL_CODE,
                    path=rel_path,
                    message=(
                        f"Path traversal ou segmento proibido detectado em SHA256SUMS.json: "
                        f"{rel_path!r}."
                    ),
                )
            )
        return None

    bundle_root = bundle_dir.resolve()
    current = bundle_dir
    for part in posix_path.parts:
        current = current / part
        if current.is_symlink():
            if findings is not None:
                findings.append(
                    VerificationFinding(
                        code=BUNDLE_SYMLINK_FORBIDDEN_CODE,
                        path=rel_path,
                        message=(
                            f"Symlink proibido detectado no caminho do bundle forense: "
                            f"{rel_path!r}."
                        ),
                    )
                )
            return None

    try:
        resolved = current.resolve()
    except OSError:
        if findings is not None:
            findings.append(
                VerificationFinding(
                    code=BUNDLE_PATH_TRAVERSAL_CODE,
                    path=rel_path,
                    message=f"Falha ao resolver caminho confinado no bundle: {rel_path!r}.",
                )
            )
        return None

    if not resolved.is_relative_to(bundle_root):
        if findings is not None:
            findings.append(
                VerificationFinding(
                    code=BUNDLE_PATH_TRAVERSAL_CODE,
                    path=rel_path,
                    message=(f"Caminho '{rel_path}' escapa do diretório raiz do bundle forense."),
                )
            )
        return None

    return current


def build_sha256sums_manifest(
    bundle_dir: Path,
    *,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Gera o manifesto ``SHA256SUMS.json`` cobrindo todos os arquivos do bundle."""
    if bundle_dir.is_symlink():
        raise ValueError(
            f"{BUNDLE_SYMLINK_FORBIDDEN_CODE}: Diretório do bundle não pode ser symlink: {bundle_dir}."
        )
    entries: dict[str, dict[str, Any]] = {}
    for file_path in sorted(bundle_dir.rglob("*")):
        rel = file_path.relative_to(bundle_dir).as_posix()
        if file_path.is_symlink():
            raise ValueError(
                f"{BUNDLE_SYMLINK_FORBIDDEN_CODE}: Symlink proibido no bundle forense: '{rel}'."
            )
        if not file_path.is_file():
            continue
        if rel == SHA256SUMS_FILENAME:
            continue
        resolved = _resolve_bundle_member_path(bundle_dir, rel)
        if resolved is None:
            raise ValueError(
                f"{BUNDLE_PATH_TRAVERSAL_CODE}: Caminho inválido ou fora do bundle forense: '{rel}'."
            )
        entries[rel] = {
            "sha256": compute_file_sha256(resolved),
            "size_bytes": resolved.stat().st_size,
        }

    manifest_digest = hashlib.sha256(_canonical_json_bytes(entries)).hexdigest()
    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": "sha256",
        "generated_at": generated_at or format_utc_timestamp(datetime.now(UTC)),
        "bundle_files": entries,
        "manifest_digest_sha256": manifest_digest,
    }


def parse_strict_json_object(raw_text: str, *, source: str) -> dict[str, Any]:
    """Wrapper fino compatível delegando para ``strict_io.strict_json_load_object``."""
    return strict_json_load_object(raw_text, source=source)


def _read_forensic_json_object(
    path: Path, rel_path: str, findings: list[VerificationFinding]
) -> dict[str, Any] | None:
    try:
        return strict_json_load_object(path, source=rel_path)
    except StrictNonFiniteNumberError as exc:
        findings.append(
            VerificationFinding(
                code=FORENSIC_NON_FINITE_NUMBER_CODE,
                path=rel_path,
                message=f"Número não finito rejeitado em '{rel_path}': {exc}",
            )
        )
        return None
    except StrictDuplicateKeyError as exc:
        findings.append(
            VerificationFinding(
                code=FORENSIC_DUPLICATE_JSON_KEY_CODE,
                path=rel_path,
                message=f"Chave JSON duplicada rejeitada em '{rel_path}': {exc}",
            )
        )
        return None
    except StrictInvalidRootError as exc:
        findings.append(
            VerificationFinding(
                code="INVALID_JSON_ROOT",
                path=rel_path,
                message=str(exc),
            )
        )
        return None
    except (OSError, StrictParseError) as exc:
        findings.append(
            VerificationFinding(
                code="INVALID_JSON",
                path=rel_path,
                message=f"Falha ao ler JSON válido em '{rel_path}': {exc}",
            )
        )
        return None


def _check_closed_keys(
    obj: dict[str, Any],
    allowed_keys: frozenset[str],
    path: str,
    findings: list[VerificationFinding],
) -> None:
    """Rejeita em modo fail-closed qualquer chave fora do schema fechado F0.1."""
    for key in sorted(k for k in obj if k not in allowed_keys):
        findings.append(
            VerificationFinding(
                code=FORENSIC_UNKNOWN_FIELD_CODE,
                path=path,
                message=f"Campo desconhecido fora do schema fechado F0.1 em '{path}': {key!r}.",
            )
        )


def _verify_recovery_drill(
    drill: Any,
    findings: list[VerificationFinding],
) -> None:
    """Valida em modo fail-closed o bloco ``recovery_drill`` de ``incident-metadata.json``."""
    rel = "incident-metadata.json"
    if not isinstance(drill, dict):
        findings.append(
            VerificationFinding(
                code=RECOVERY_DRILL_INVALID_CODE,
                path=rel,
                message=(
                    "Campo 'recovery_drill' em incident-metadata.json deve ser um objeto JSON "
                    f"válido (obtido: {type(drill).__name__})."
                ),
            )
        )
        return

    _check_closed_keys(drill, RECOVERY_DRILL_ALLOWED_KEYS, f"{rel}:recovery_drill", findings)

    for status_key in (
        "sqliteBackupRestore",
        "integrityCheck",
        "syntheticCredentialReplacement",
    ):
        status_val = drill.get(status_key)
        if status_val != "PASS":
            findings.append(
                VerificationFinding(
                    code=RECOVERY_DRILL_INVALID_CODE,
                    path=rel,
                    message=(
                        f"Campo 'recovery_drill.{status_key}' deve ser 'PASS' "
                        f"(obtido: {status_val!r})."
                    ),
                )
            )

    backup_sha = drill.get("backupSha256")
    if not isinstance(backup_sha, str) or not _SHA256_HEX_RE.match(backup_sha):
        findings.append(
            VerificationFinding(
                code=RECOVERY_DRILL_INVALID_CODE,
                path=rel,
                message=(
                    "Campo 'recovery_drill.backupSha256' deve ser um hash SHA-256 hexadecimal "
                    f"minúsculo de 64 caracteres (obtido: {backup_sha!r})."
                ),
            )
        )

    at_raw = drill.get("at")
    try:
        parse_utc_timestamp(at_raw)  # type: ignore[arg-type]
    except ValueError as exc:
        findings.append(
            VerificationFinding(
                code=RECOVERY_DRILL_INVALID_CODE,
                path=rel,
                message=f"Campo 'recovery_drill.at' inválido: {exc}",
            )
        )

    if "scope" in drill:
        scope_val = drill.get("scope")
        if not isinstance(scope_val, str) or not scope_val.strip():
            findings.append(
                VerificationFinding(
                    code=RECOVERY_DRILL_INVALID_CODE,
                    path=rel,
                    message=(
                        "Campo 'recovery_drill.scope' deve ser uma string não vazia "
                        f"(obtido: {scope_val!r})."
                    ),
                )
            )


def _verify_v1_h5_integrity_check(
    check: Any,
    *,
    require_mandatory: bool,
    path: str,
    context_label: str,
    findings: list[VerificationFinding],
) -> None:
    """Valida em modo fail-closed o schema ``v1_h5_integrity_check``."""
    if not isinstance(check, dict):
        findings.append(
            VerificationFinding(
                code=(
                    V1_H5_INTEGRITY_REQUIRED_CODE
                    if require_mandatory
                    else V1_H5_INTEGRITY_CHECK_INVALID_CODE
                ),
                path=path,
                message=(
                    f"{context_label} deve registrar objeto 'v1_h5_integrity_check' válido "
                    f"(campos: {', '.join(V1_H5_INTEGRITY_CHECK_REQUIRED_FIELDS)})."
                ),
            )
        )
        return

    _check_closed_keys(check, V1_H5_INTEGRITY_CHECK_ALLOWED_KEYS, path, findings)

    required_flag = check.get("required")
    targets = check.get("targets")
    preserve = check.get("preserve_before_termination")
    targets_valid = isinstance(targets, list) and set(V1_H5_INTEGRITY_TARGETS).issubset(
        {str(t) for t in targets}
    )
    if require_mandatory and required_flag is not True:
        findings.append(
            VerificationFinding(
                code=V1_H5_INTEGRITY_REQUIRED_CODE,
                path=path,
                message=(
                    f"{context_label} exige 'v1_h5_integrity_check.required=True' para contenção "
                    f"obrigatória TRACE L5 (obtido: {check!r})."
                ),
            )
        )
    if (
        (not isinstance(required_flag, bool) and not require_mandatory)
        or not targets_valid
        or preserve is not True
    ):
        findings.append(
            VerificationFinding(
                code=V1_H5_INTEGRITY_CHECK_INVALID_CODE,
                path=path,
                message=(
                    f"{context_label} possui 'v1_h5_integrity_check' inválido "
                    f"(esperado required={'True' if require_mandatory else 'bool'}, "
                    f"targets contendo {list(V1_H5_INTEGRITY_TARGETS)}, "
                    f"preserve_before_termination=True; obtido: {check!r})."
                ),
            )
        )


def _requires_l5_alert_meta(alert_meta: dict[str, Any] | None) -> bool:
    """Indica se o alerta exige contenção obrigatória TRACE L5 e integridade V1/H5."""
    if not isinstance(alert_meta, dict):
        return False
    raw_tripwire = alert_meta.get("tripwire")
    normalized_tripwire = raw_tripwire.strip().upper() if isinstance(raw_tripwire, str) else ""
    return (
        alert_meta.get("category") in MANDATORY_L5_CATEGORIES
        or alert_meta.get("alertname") in MANDATORY_L5_ALERTNAMES
        or normalized_tripwire in MANDATORY_L5_TRIPWIRES
    )


def _target_identity_key_from_parts(
    target_scope: str,
    *,
    namespace: str = "",
    pod: str = "",
    node_name: str = "",
    instance: str = "",
    tenant_id: str = "",
) -> tuple[str, str, str]:
    """Retorna chave determinística de identidade do alvo de contenção."""
    if target_scope == AlertTargetScope.TENANT.value:
        return (AlertTargetScope.TENANT.value, tenant_id, "")
    if target_scope == AlertTargetScope.RUNTIME_INSTANCE.value:
        return (AlertTargetScope.RUNTIME_INSTANCE.value, instance, "")
    if target_scope == AlertTargetScope.HOST_ENDPOINT.value:
        return (AlertTargetScope.HOST_ENDPOINT.value, node_name, "")
    return (AlertTargetScope.KUBERNETES_POD.value, namespace, pod)


def _alert_target_key(alert: AlertContext) -> tuple[str, str, str]:
    return _target_identity_key_from_parts(
        alert.target_scope.value,
        namespace=alert.k8s_ns_name,
        pod=alert.k8s_pod_name,
        node_name=alert.k8s_node_name,
        instance=alert.instance,
        tenant_id=alert.tenant_id,
    )


def _alert_meta_target_key(alert_meta: dict[str, Any]) -> tuple[str, str, str]:
    scope = str(alert_meta.get("target_scope") or AlertTargetScope.KUBERNETES_POD.value)
    return _target_identity_key_from_parts(
        scope,
        namespace=str(alert_meta.get("k8s_ns_name") or ""),
        pod=str(alert_meta.get("k8s_pod_name") or ""),
        node_name=str(alert_meta.get("k8s_node_name") or ""),
        instance=str(alert_meta.get("instance") or ""),
        tenant_id=str(alert_meta.get("tenant_id") or ""),
    )


def _plan_entry_target_key(entry: dict[str, Any]) -> tuple[str, str, str]:
    scope = str(entry.get("target_scope") or AlertTargetScope.KUBERNETES_POD.value)
    target_obj = entry.get("target") if isinstance(entry.get("target"), dict) else {}
    return _target_identity_key_from_parts(
        scope,
        namespace=str(target_obj.get("namespace") or ""),
        pod=str(target_obj.get("pod") or ""),
        node_name=str(target_obj.get("node_name") or ""),
        instance=str(target_obj.get("instance") or ""),
        tenant_id=str(target_obj.get("tenant_id") or ""),
    )


def _verify_label_patch_entry(
    label_patch: Any,
    *,
    target_entry: Any,
    rel: str,
    context_prefix: str,
    findings: list[VerificationFinding],
) -> None:
    """Valida ``label_patch`` (alvo name/namespace, label de quarentena e remoção de seletor Service)."""
    metadata = label_patch.get("metadata") if isinstance(label_patch, dict) else None
    patch_name = metadata.get("name") if isinstance(metadata, dict) else None
    patch_ns = metadata.get("namespace") if isinstance(metadata, dict) else None
    target_pod = target_entry.get("pod") if isinstance(target_entry, dict) else None
    target_ns = target_entry.get("namespace") if isinstance(target_entry, dict) else None
    if (
        not isinstance(patch_name, str)
        or not patch_name.strip()
        or not isinstance(patch_ns, str)
        or not patch_ns.strip()
        or not isinstance(target_pod, str)
        or not target_pod.strip()
        or not isinstance(target_ns, str)
        or not target_ns.strip()
        or patch_name != target_pod
        or patch_ns != target_ns
    ):
        findings.append(
            VerificationFinding(
                code=QUARANTINE_LABEL_PATCH_TARGET_MISMATCH_CODE,
                path=rel,
                message=(
                    f"{context_prefix}label_patch.metadata ({patch_ns!r}/{patch_name!r}) "
                    f"diverge de target ({target_ns!r}/{target_pod!r})."
                ),
            )
        )

    labels = metadata.get("labels") if isinstance(metadata, dict) else None
    if not isinstance(labels, dict) or labels.get(QUARANTINE_LABEL_KEY) != QUARANTINE_LABEL_VALUE:
        findings.append(
            VerificationFinding(
                code="QUARANTINE_LABEL_MISSING",
                path=rel,
                message=(
                    f"{context_prefix}Patch de quarentena deve definir {QUARANTINE_LABEL_KEY}="
                    f"{QUARANTINE_LABEL_VALUE}."
                ),
            )
        )

    if (
        not isinstance(labels, dict)
        or SERVICE_SELECTOR_LABEL_KEY not in labels
        or labels.get(SERVICE_SELECTOR_LABEL_KEY) is not None
    ):
        findings.append(
            VerificationFinding(
                code="SERVICE_SELECTOR_NOT_REMOVED",
                path=rel,
                message=(
                    f"{context_prefix}Patch de quarentena deve remover o seletor de Service "
                    f"({SERVICE_SELECTOR_LABEL_KEY}: null)."
                ),
            )
        )


def _verify_host_isolation_and_ccnp(
    entry: dict[str, Any],
    findings: list[VerificationFinding],
    *,
    mode: Any,
    rel: str,
    entry_path_prefix: str,
    context_prefix: str,
    requires_host_isolation: bool,
    expected_node_name: str,
) -> None:
    """Valida fail-closed o contrato ``host_isolation`` + ``host_network_policy`` (CCNP)."""
    host_isolation = entry.get("host_isolation")
    host_netpol = entry.get("host_network_policy")
    if not requires_host_isolation and host_isolation is None and host_netpol is None:
        return

    ccnp_name: str | None = None
    if mode in {"dry-run", "kubernetes"} or host_netpol is not None:
        if not isinstance(host_netpol, dict):
            findings.append(
                VerificationFinding(
                    code=HOST_NETPOL_MISSING_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Manifesto CiliumClusterwideNetworkPolicy "
                        "(host_network_policy) ausente para isolamento de host."
                    ),
                )
            )
        else:
            _check_closed_keys(
                host_netpol,
                QUARANTINE_HOST_NETPOL_ALLOWED_KEYS,
                f"{entry_path_prefix}:host_network_policy",
                findings,
            )
            if (
                host_netpol.get("apiVersion") != "cilium.io/v2"
                or host_netpol.get("kind") != "CiliumClusterwideNetworkPolicy"
            ):
                findings.append(
                    VerificationFinding(
                        code=HOST_NETPOL_INVALID_CODE,
                        path=rel,
                        message=(
                            f"{context_prefix}host_network_policy deve declarar "
                            "apiVersion='cilium.io/v2' e kind='CiliumClusterwideNetworkPolicy'."
                        ),
                    )
                )
            ccnp_meta = host_netpol.get("metadata")
            if not isinstance(ccnp_meta, dict):
                findings.append(
                    VerificationFinding(
                        code=HOST_NETPOL_INVALID_CODE,
                        path=rel,
                        message=f"{context_prefix}host_network_policy.metadata ausente ou inválido.",
                    )
                )
            else:
                _check_closed_keys(
                    ccnp_meta,
                    QUARANTINE_HOST_NETPOL_METADATA_ALLOWED_KEYS,
                    f"{entry_path_prefix}:host_network_policy.metadata",
                    findings,
                )
                raw_name = ccnp_meta.get("name")
                if (
                    not isinstance(raw_name, str)
                    or not raw_name.startswith("host-quarantine-")
                    or not _K8S_DNS1123_RE.fullmatch(raw_name)
                ):
                    findings.append(
                        VerificationFinding(
                            code=HOST_NETPOL_INVALID_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}host_network_policy.metadata.name inválido "
                                f"({raw_name!r}); esperado 'host-quarantine-<node>' DNS-1123."
                            ),
                        )
                    )
                else:
                    ccnp_name = raw_name
                ccnp_labels = ccnp_meta.get("labels")
                if (
                    not isinstance(ccnp_labels, dict)
                    or ccnp_labels.get(QUARANTINE_LABEL_KEY) != QUARANTINE_LABEL_VALUE
                    or ccnp_labels.get(HOST_QUARANTINE_LABEL_KEY) != HOST_QUARANTINE_LABEL_VALUE
                ):
                    findings.append(
                        VerificationFinding(
                            code=HOST_NETPOL_INVALID_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}host_network_policy.metadata.labels deve declarar "
                                f"{QUARANTINE_LABEL_KEY}={QUARANTINE_LABEL_VALUE} e "
                                f"{HOST_QUARANTINE_LABEL_KEY}={HOST_QUARANTINE_LABEL_VALUE}."
                            ),
                        )
                    )

            ccnp_spec = host_netpol.get("spec")
            if not isinstance(ccnp_spec, dict):
                findings.append(
                    VerificationFinding(
                        code=HOST_NETPOL_INVALID_CODE,
                        path=rel,
                        message=f"{context_prefix}host_network_policy.spec ausente ou inválido.",
                    )
                )
            else:
                _check_closed_keys(
                    ccnp_spec,
                    QUARANTINE_HOST_NETPOL_SPEC_ALLOWED_KEYS,
                    f"{entry_path_prefix}:host_network_policy.spec",
                    findings,
                )
                node_selector = ccnp_spec.get("nodeSelector")
                if isinstance(node_selector, dict):
                    _check_closed_keys(
                        node_selector,
                        QUARANTINE_HOST_NETPOL_NODE_SELECTOR_ALLOWED_KEYS,
                        f"{entry_path_prefix}:host_network_policy.spec.nodeSelector",
                        findings,
                    )
                ns_match = (
                    node_selector.get("matchLabels") if isinstance(node_selector, dict) else None
                )
                expected_ns_match = (
                    {"kubernetes.io/hostname": expected_node_name} if expected_node_name else None
                )
                if (
                    not isinstance(ns_match, dict)
                    or expected_ns_match is None
                    or ns_match != expected_ns_match
                ):
                    findings.append(
                        VerificationFinding(
                            code=HOST_NETPOL_NODE_SELECTOR_INVALID_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}host_network_policy.spec.nodeSelector.matchLabels "
                                f"deve ser {expected_ns_match!r} (obtido: {ns_match!r})."
                            ),
                        )
                    )
                if ccnp_spec.get("ingress") != []:
                    findings.append(
                        VerificationFinding(
                            code=HOST_NETPOL_INGRESS_NOT_DENY_ALL_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}host_network_policy.spec.ingress deve ser [] "
                                "(bloqueio total de entrada no host)."
                            ),
                        )
                    )
                egress_rules = ccnp_spec.get("egress")
                if not isinstance(egress_rules, list) or not egress_rules:
                    findings.append(
                        VerificationFinding(
                            code=HOST_NETPOL_CONTROL_PLANE_MISSING_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}host_network_policy.spec.egress deve preservar "
                                "explicitamente o endpoint de plano de controle (kube-apiserver)."
                            ),
                        )
                    )
                else:
                    has_control_plane = False
                    overpermissive = False
                    for rule_item in egress_rules:
                        if not isinstance(rule_item, dict):
                            overpermissive = True
                            continue
                        to_entities = rule_item.get("toEntities")
                        if isinstance(to_entities, list):
                            entity_set = {str(e).strip() for e in to_entities}
                            if entity_set & HOST_QUARANTINE_FORBIDDEN_EGRESS_ENTITIES:
                                overpermissive = True
                        for cidr_key in ("toCIDR", "toCIDRSet"):
                            raw_cidrs = rule_item.get(cidr_key)
                            if isinstance(raw_cidrs, list):
                                for cidr_item in raw_cidrs:
                                    cidr_val = (
                                        cidr_item.get("cidr")
                                        if isinstance(cidr_item, dict)
                                        else cidr_item
                                    )
                                    if str(cidr_val).strip() in {"0.0.0.0/0", "::/0"}:
                                        overpermissive = True
                        to_ports = rule_item.get("toPorts")
                        if not isinstance(to_ports, list) or not to_ports:
                            overpermissive = True
                            continue
                        if (
                            isinstance(to_entities, list)
                            and HOST_QUARANTINE_CONTROL_PLANE_ENTITY in to_entities
                        ):
                            for port_block in to_ports:
                                ports_list = (
                                    port_block.get("ports")
                                    if isinstance(port_block, dict)
                                    else None
                                )
                                if isinstance(ports_list, list) and any(
                                    isinstance(p, dict)
                                    and str(p.get("port")) == HOST_QUARANTINE_CONTROL_PLANE_PORT
                                    and str(p.get("protocol", "")).upper() == "TCP"
                                    for p in ports_list
                                ):
                                    has_control_plane = True
                    if not has_control_plane:
                        findings.append(
                            VerificationFinding(
                                code=HOST_NETPOL_CONTROL_PLANE_MISSING_CODE,
                                path=rel,
                                message=(
                                    f"{context_prefix}host_network_policy.spec.egress deve preservar "
                                    f"explicitamente {HOST_QUARANTINE_CONTROL_PLANE_ENTITY} na porta "
                                    f"TCP {HOST_QUARANTINE_CONTROL_PLANE_PORT}."
                                ),
                            )
                        )
                    if overpermissive:
                        findings.append(
                            VerificationFinding(
                                code=HOST_NETPOL_EGRESS_OVERPERMISSIVE_CODE,
                                path=rel,
                                message=(
                                    f"{context_prefix}host_network_policy.spec.egress contém regra "
                                    "superpermissiva (entidade ampla, CIDR irrestrito ou ausência de toPorts)."
                                ),
                            )
                        )

    if host_isolation is None:
        if requires_host_isolation:
            findings.append(
                VerificationFinding(
                    code=HOST_ISOLATION_MISSING,
                    path=rel,
                    message=(
                        f"{context_prefix}Plano exige 'host_isolation' (Endpoint Isolation) "
                        "para alerta SEV-1 com host/nó ou escopo 'host_endpoint'."
                    ),
                )
            )
        return

    if not isinstance(host_isolation, dict):
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}Campo 'host_isolation' deve ser objeto JSON válido "
                    f"(obtido: {type(host_isolation).__name__})."
                ),
            )
        )
        return

    _check_closed_keys(
        host_isolation,
        HOST_ISOLATION_ALLOWED_KEYS,
        f"{entry_path_prefix}:host_isolation",
        findings,
    )

    raw_node = host_isolation.get("node_name")
    validated_node = ""
    if not isinstance(raw_node, str):
        findings.append(
            VerificationFinding(
                code=HOST_NODE_NAME_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.node_name deve ser string RFC 1123 "
                    f"(obtido: {raw_node!r})."
                ),
            )
        )
    else:
        try:
            validated_node = _validate_k8s_node_name(raw_node)
        except ValueError as exc:
            findings.append(
                VerificationFinding(
                    code=HOST_NODE_NAME_INVALID,
                    path=rel,
                    message=f"{context_prefix}host_isolation.node_name inválido: {exc}",
                )
            )

    if expected_node_name and validated_node and validated_node != expected_node_name:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.node_name ({validated_node!r}) diverge "
                    f"do nó esperado ({expected_node_name!r})."
                ),
            )
        )

    iso_node = host_isolation.get("node")
    if (
        not isinstance(iso_node, str)
        or not _K8S_NODE_RFC1123_RE.fullmatch(iso_node)
        or (expected_node_name and iso_node != expected_node_name)
    ):
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_NODE_MISMATCH_CODE,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.node ({iso_node!r}) diverge de "
                    f"target.node ({expected_node_name!r})."
                ),
            )
        )

    expected_taint = f"{HOST_QUARANTINE_TAINT_KEY}={HOST_QUARANTINE_TAINT_VALUE}"
    if host_isolation.get("taint") != expected_taint:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.taint inválido "
                    f"({host_isolation.get('taint')!r}); esperado {expected_taint!r}."
                ),
            )
        )

    if host_isolation.get("preserve_forensics_before_drain") is not True:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.preserve_forensics_before_drain deve ser "
                    "True para preservar evidências forenses antes de qualquer drenagem."
                ),
            )
        )

    expected_applied = mode == "kubernetes"
    actual_applied = host_isolation.get("applied")
    if not isinstance(actual_applied, bool) or actual_applied is not expected_applied:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.applied ({actual_applied!r}) incompatível "
                    f"com mode={mode!r} (esperado: {expected_applied!r})."
                ),
            )
        )

    if not validated_node:
        return

    expected_cordon = ["kubectl", "cordon", validated_node]
    expected_taint_cmd = [
        "kubectl",
        "taint",
        "nodes",
        validated_node,
        expected_taint,
        "--overwrite",
    ]
    if host_isolation.get("cordon_command") != expected_cordon:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.cordon_command inválido "
                    f"({host_isolation.get('cordon_command')!r}); esperado {expected_cordon!r}."
                ),
            )
        )
    if host_isolation.get("taint_command") != expected_taint_cmd:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation.taint_command inválido "
                    f"({host_isolation.get('taint_command')!r}); esperado {expected_taint_cmd!r}."
                ),
            )
        )

    iso_commands = host_isolation.get("commands")
    has_iso_cordon = isinstance(iso_commands, list) and expected_cordon in iso_commands
    has_iso_taint = isinstance(iso_commands, list) and expected_taint_cmd in iso_commands
    if (
        host_isolation.get("required") is not True
        or host_isolation.get("cordon") is not True
        or host_isolation.get("preserve_control_plane") is not True
        or host_isolation.get("preserve_forensic_collection") is not True
        or host_isolation.get("fail_closed") is not True
        or (ccnp_name is not None and host_isolation.get("host_firewall_policy_name") != ccnp_name)
        or not has_iso_cordon
        or not has_iso_taint
    ):
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}host_isolation inválido: exige required=true, cordon=true, "
                    f"taint='{expected_taint}', preserve_control_plane=true, "
                    "preserve_forensic_collection=true, fail_closed=true e comandos kubectl."
                ),
            )
        )

    commands = entry.get("commands")
    if mode in {"dry-run", "kubernetes"} and (
        not isinstance(commands, list)
        or expected_cordon not in commands
        or expected_taint_cmd not in commands
    ):
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}commands deve incluir {expected_cordon!r} e "
                    f"{expected_taint_cmd!r} para isolamento de host/nó."
                ),
            )
        )

    containment_actions = entry.get("containment_actions")
    has_cordon_action = isinstance(containment_actions, list) and any(
        isinstance(item, dict)
        and item.get("action") == "cordon_host_node"
        and item.get("node_name") == validated_node
        and item.get("command") == expected_cordon
        and item.get("preserve_forensics_before_drain") is True
        for item in containment_actions
    )
    has_taint_action = isinstance(containment_actions, list) and any(
        isinstance(item, dict)
        and item.get("action") == "taint_host_node_quarantine"
        and item.get("node_name") == validated_node
        and item.get("taint") == expected_taint
        and item.get("command") == expected_taint_cmd
        and item.get("preserve_forensics_before_drain") is True
        for item in containment_actions
    )
    if not has_cordon_action or not has_taint_action:
        findings.append(
            VerificationFinding(
                code=HOST_ISOLATION_INVALID,
                path=rel,
                message=(
                    f"{context_prefix}containment_actions deve registrar ações "
                    "'cordon_host_node' e 'taint_host_node_quarantine' consistentes com "
                    "host_isolation."
                ),
            )
        )


def _verify_target_containment_entry(
    entry: dict[str, Any],
    findings: list[VerificationFinding],
    *,
    mode: Any,
    rel: str,
    alert_meta: dict[str, Any] | None = None,
    context_prefix: str = "",
) -> None:
    """Valida um bloco de contenção (alvo primário ou item de ``additional_targets``)."""
    commands = entry.get("commands")
    if isinstance(commands, list):
        for cmd in commands:
            cmd_str = " ".join(str(part) for part in cmd) if isinstance(cmd, list) else str(cmd)
            lowered = cmd_str.lower()
            for prohibited in PROHIBITED_DESTRUCTIVE_COMMANDS:
                if prohibited in lowered:
                    findings.append(
                        VerificationFinding(
                            code="DESTRUCTIVE_COMMAND_PROHIBITED",
                            path=rel,
                            message=(
                                f"{context_prefix}Comando destrutivo proibido detectado antes da "
                                f"preservação forense: {cmd_str!r}."
                            ),
                        )
                    )

    target_scope = entry.get("target_scope", AlertTargetScope.KUBERNETES_POD.value)
    if target_scope not in {
        AlertTargetScope.KUBERNETES_POD.value,
        AlertTargetScope.HOST_ENDPOINT.value,
        AlertTargetScope.RUNTIME_INSTANCE.value,
        AlertTargetScope.TENANT.value,
    }:
        findings.append(
            VerificationFinding(
                code="QUARANTINE_INVALID_TARGET_SCOPE",
                path=rel,
                message=f"{context_prefix}target_scope inválido em quarantine-plan.json: {target_scope!r}.",
            )
        )

    if "tripwire" in entry:
        entry_tripwire = entry.get("tripwire")
        if not isinstance(entry_tripwire, str) or entry_tripwire not in VALID_TRIPWIRE_IDS:
            findings.append(
                VerificationFinding(
                    code=INVALID_TRIPWIRE_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Campo 'tripwire' inválido em quarantine-plan.json: "
                        f"{entry_tripwire!r} (permitidos: {sorted(VALID_TRIPWIRE_IDS)})."
                    ),
                )
            )

    if alert_meta is not None:
        expected_tripwire = alert_meta.get("tripwire")
        actual_tripwire = entry.get("tripwire")
        if (
            expected_tripwire is not None or actual_tripwire is not None
        ) and actual_tripwire != expected_tripwire:
            findings.append(
                VerificationFinding(
                    code=TRIPWIRE_MISMATCH_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Campo 'tripwire' em quarantine-plan.json "
                        f"({actual_tripwire!r}) diverge de incident-metadata.json "
                        f"({expected_tripwire!r})."
                    ),
                )
            )

    entry_path_prefix = f"{rel}:{context_prefix.rstrip(': ')}" if context_prefix else rel
    target_entry = entry.get("target")
    if isinstance(target_entry, dict):
        _check_closed_keys(
            target_entry,
            QUARANTINE_TARGET_ALLOWED_KEYS,
            f"{entry_path_prefix}:target",
            findings,
        )

    raw_actions = entry.get("containment_actions")
    if isinstance(raw_actions, list):
        for action_idx, action_item in enumerate(raw_actions):
            if isinstance(action_item, dict):
                _check_closed_keys(
                    action_item,
                    QUARANTINE_CONTAINMENT_ACTION_ALLOWED_KEYS,
                    f"{entry_path_prefix}:containment_actions[{action_idx}]",
                    findings,
                )

    network_policy_entry = entry.get("network_policy")
    if isinstance(network_policy_entry, dict):
        _check_closed_keys(
            network_policy_entry,
            QUARANTINE_NETWORK_POLICY_ALLOWED_KEYS,
            f"{entry_path_prefix}:network_policy",
            findings,
        )
        netpol_metadata = network_policy_entry.get("metadata")
        if isinstance(netpol_metadata, dict):
            _check_closed_keys(
                netpol_metadata,
                QUARANTINE_NETWORK_POLICY_METADATA_ALLOWED_KEYS,
                f"{entry_path_prefix}:network_policy.metadata",
                findings,
            )
        netpol_spec = network_policy_entry.get("spec")
        if isinstance(netpol_spec, dict):
            _check_closed_keys(
                netpol_spec,
                QUARANTINE_NETWORK_POLICY_SPEC_ALLOWED_KEYS,
                f"{entry_path_prefix}:network_policy.spec",
                findings,
            )
            netpol_pod_selector = netpol_spec.get("podSelector")
            if isinstance(netpol_pod_selector, dict):
                _check_closed_keys(
                    netpol_pod_selector,
                    QUARANTINE_NETWORK_POLICY_POD_SELECTOR_ALLOWED_KEYS,
                    f"{entry_path_prefix}:network_policy.spec.podSelector",
                    findings,
                )

    label_patch_entry = entry.get("label_patch")
    if isinstance(label_patch_entry, dict):
        _check_closed_keys(
            label_patch_entry,
            QUARANTINE_LABEL_PATCH_ALLOWED_KEYS,
            f"{entry_path_prefix}:label_patch",
            findings,
        )
        label_patch_metadata = label_patch_entry.get("metadata")
        if isinstance(label_patch_metadata, dict):
            _check_closed_keys(
                label_patch_metadata,
                QUARANTINE_LABEL_PATCH_METADATA_ALLOWED_KEYS,
                f"{entry_path_prefix}:label_patch.metadata",
                findings,
            )

    runtime_halt_entry = entry.get("runtime_halt")
    if isinstance(runtime_halt_entry, dict):
        _check_closed_keys(
            runtime_halt_entry,
            QUARANTINE_RUNTIME_HALT_ALLOWED_KEYS,
            f"{entry_path_prefix}:runtime_halt",
            findings,
        )

    tenant_containment_entry = entry.get("tenant_containment")
    if isinstance(tenant_containment_entry, dict):
        _check_closed_keys(
            tenant_containment_entry,
            QUARANTINE_TENANT_CONTAINMENT_ALLOWED_KEYS,
            f"{entry_path_prefix}:tenant_containment",
            findings,
        )

    requires_l5 = _requires_l5_alert_meta(alert_meta) or _requires_l5_alert_meta(entry)

    if alert_meta is not None:
        plan_key = _plan_entry_target_key(entry)
        meta_key = _alert_meta_target_key(alert_meta)
        target_obj = entry.get("target") if isinstance(entry.get("target"), dict) else {}
        plan_node = str(target_obj.get("node") or "")
        meta_node = str(alert_meta.get("node") or "")
        plan_node_name = str(target_obj.get("node_name") or "")
        meta_node_name = str(alert_meta.get("k8s_node_name") or "")
        target_scope_field = target_obj.get("scope")
        scope_field_mismatch = (
            isinstance(target_scope_field, str)
            and bool(target_scope_field)
            and target_scope_field != target_scope
        )
        if (
            plan_key != meta_key
            or plan_node != meta_node
            or plan_node_name != meta_node_name
            or scope_field_mismatch
        ):
            findings.append(
                VerificationFinding(
                    code=QUARANTINE_TARGET_MISMATCH_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Alvo de quarentena ({plan_key!r}) diverge do alvo "
                        f"declarado em incident-metadata.json ({meta_key!r})."
                    ),
                )
            )

    if target_scope == AlertTargetScope.TENANT.value:
        if mode == "kubernetes":
            findings.append(
                VerificationFinding(
                    code="TENANT_KUBERNETES_MODE_UNSUPPORTED",
                    path=rel,
                    message=(
                        f"{context_prefix}Modo kubernetes não é suportado para alertas em escopo 'tenant' "
                        "(ausência de k8s_ns_name/k8s_pod_name)."
                    ),
                )
            )
        target_obj = entry.get("target")
        raw_tenant = target_obj.get("tenant_id") if isinstance(target_obj, dict) else ""
        try:
            validated_tenant = _validate_tenant_id(str(raw_tenant or ""))
        except ValueError:
            validated_tenant = ""
            findings.append(
                VerificationFinding(
                    code="TENANT_TARGET_MISSING",
                    path=rel,
                    message=f"{context_prefix}Plano em escopo 'tenant' deve registrar target.tenant_id válido.",
                )
            )
        tenant_containment = entry.get("tenant_containment")
        if (
            not isinstance(tenant_containment, dict)
            or tenant_containment.get("fail_closed") is not True
            or (validated_tenant and tenant_containment.get("tenant_id") != validated_tenant)
        ):
            findings.append(
                VerificationFinding(
                    code="TENANT_CONTAINMENT_MISSING",
                    path=rel,
                    message=(
                        f"{context_prefix}Plano em escopo 'tenant' deve registrar tenant_containment "
                        "fail-closed com tenant_id válido."
                    ),
                )
            )
        else:
            tc_trace = tenant_containment.get("trace_level")
            if requires_l5:
                if tc_trace != "L5":
                    findings.append(
                        VerificationFinding(
                            code=L5_TRACE_LEVEL_INVALID_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}tenant_containment.trace_level inválido ({tc_trace!r}); "
                                "esperado 'L5' para contenção obrigatória TRACE L5."
                            ),
                        )
                    )
                if tenant_containment.get("audit_anchor") != AUDIT_ANCHOR_FS_H5_V1:
                    findings.append(
                        VerificationFinding(
                            code=L5_AUDIT_ANCHOR_MISSING_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}tenant_containment.audit_anchor deve ser '{AUDIT_ANCHOR_FS_H5_V1}' "
                                f"(obtido: {tenant_containment.get('audit_anchor')!r})."
                            ),
                        )
                    )
                _verify_v1_h5_integrity_check(
                    tenant_containment.get("v1_h5_integrity_check"),
                    require_mandatory=True,
                    path=rel,
                    context_label=f"{context_prefix}tenant_containment",
                    findings=findings,
                )
            elif tc_trace not in TENANT_NON_L5_TRACE_LEVELS:
                findings.append(
                    VerificationFinding(
                        code="TENANT_CONTAINMENT_MISSING",
                        path=rel,
                        message=(
                            f"{context_prefix}Plano em escopo 'tenant' deve registrar tenant_containment "
                            "fail-closed com tenant_id e trace_level TRACE L2/L3."
                        ),
                    )
                )
            elif "v1_h5_integrity_check" in tenant_containment:
                _verify_v1_h5_integrity_check(
                    tenant_containment.get("v1_h5_integrity_check"),
                    require_mandatory=False,
                    path=rel,
                    context_label=f"{context_prefix}tenant_containment",
                    findings=findings,
                )
            tc_actions = tenant_containment.get("actions")
            if (
                not isinstance(tc_actions, list)
                or not tc_actions
                or any(not isinstance(action, str) for action in tc_actions)
                or frozenset(tc_actions) != REQUIRED_TENANT_CONTAINMENT_ACTIONS
            ):
                findings.append(
                    VerificationFinding(
                        code=TENANT_CONTAINMENT_ACTIONS_INVALID_CODE,
                        path=rel,
                        message=(
                            f"{context_prefix}tenant_containment.actions inválido ({tc_actions!r}); "
                            "esperado conjunto exato "
                            f"{sorted(REQUIRED_TENANT_CONTAINMENT_ACTIONS)!r}."
                        ),
                    )
                )
        containment_actions = entry.get("containment_actions")
        action_names = {
            item.get("action") for item in (containment_actions or []) if isinstance(item, dict)
        }
        if not REQUIRED_TENANT_CONTAINMENT_ACTIONS.issubset(action_names):
            findings.append(
                VerificationFinding(
                    code=TENANT_CONTAINMENT_ACTIONS_MISSING_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Plano em escopo 'tenant' deve registrar ações TRACE L2/L3 "
                        "(enforce_tenant_trace_throttle_l2 e revoke_tenant_credentials_l3) "
                        "em containment_actions."
                    ),
                )
            )
    elif target_scope == AlertTargetScope.RUNTIME_INSTANCE.value:
        if mode == "kubernetes":
            findings.append(
                VerificationFinding(
                    code="RUNTIME_INSTANCE_KUBERNETES_MODE_UNSUPPORTED",
                    path=rel,
                    message=(
                        f"{context_prefix}Modo kubernetes não é suportado para alertas em escopo "
                        "'runtime_instance' (ausência de k8s_ns_name/k8s_pod_name)."
                    ),
                )
            )
        target_obj = entry.get("target")
        raw_instance = target_obj.get("instance") if isinstance(target_obj, dict) else ""
        if not isinstance(raw_instance, str) or not raw_instance.strip():
            findings.append(
                VerificationFinding(
                    code="RUNTIME_INSTANCE_TARGET_MISSING",
                    path=rel,
                    message=f"{context_prefix}Plano runtime_instance deve registrar target.instance válido.",
                )
            )
        containment_actions = entry.get("containment_actions")
        has_runtime_halt_action = isinstance(containment_actions, list) and any(
            isinstance(item, dict) and item.get("action") == "enforce_runtime_emergency_halt"
            for item in containment_actions
        )
        if not has_runtime_halt_action:
            findings.append(
                VerificationFinding(
                    code="RUNTIME_CONTAINMENT_ACTIONS_MISSING",
                    path=rel,
                    message=(
                        f"{context_prefix}Plano runtime_instance deve registrar ação "
                        "enforce_runtime_emergency_halt em containment_actions."
                    ),
                )
            )
    elif target_scope == AlertTargetScope.HOST_ENDPOINT.value:
        raw_target_node = target_entry.get("node_name") if isinstance(target_entry, dict) else ""
        try:
            _validate_k8s_node_name(str(raw_target_node or ""))
        except ValueError:
            findings.append(
                VerificationFinding(
                    code=HOST_NODE_NAME_INVALID,
                    path=rel,
                    message=(
                        f"{context_prefix}Plano em escopo 'host_endpoint' deve registrar "
                        f"target.node_name RFC 1123 válido (obtido: {raw_target_node!r})."
                    ),
                )
            )
    elif mode in {"dry-run", "kubernetes", "runtime"}:
        _verify_label_patch_entry(
            entry.get("label_patch"),
            target_entry=target_entry,
            rel=rel,
            context_prefix=context_prefix,
            findings=findings,
        )

        if mode in {"dry-run", "kubernetes"}:
            containment_actions = entry.get("containment_actions")
            has_disconnect = isinstance(containment_actions, list) and any(
                isinstance(item, dict)
                and item.get("action") == "disconnect_service_endpoints"
                and isinstance(item.get("command"), list)
                and f"{SERVICE_SELECTOR_LABEL_KEY}-" in item["command"]
                for item in containment_actions
            )
            if not has_disconnect:
                findings.append(
                    VerificationFinding(
                        code="SERVICE_DISCONNECT_ACTION_MISSING",
                        path=rel,
                        message=(
                            f"{context_prefix}containment_actions deve registrar ação "
                            f"disconnect_service_endpoints removendo {SERVICE_SELECTOR_LABEL_KEY}-."
                        ),
                    )
                )

            netpol = entry.get("network_policy")
            if not isinstance(netpol, dict) or netpol.get("kind") != "NetworkPolicy":
                findings.append(
                    VerificationFinding(
                        code="QUARANTINE_NETPOL_MISSING",
                        path=rel,
                        message=f"{context_prefix}Manifesto NetworkPolicy de isolamento total ausente.",
                    )
                )
            else:
                netpol_meta = netpol.get("metadata")
                netpol_name = netpol_meta.get("name") if isinstance(netpol_meta, dict) else None
                if not isinstance(netpol_name, str) or not _K8S_DNS1123_RE.fullmatch(netpol_name):
                    findings.append(
                        VerificationFinding(
                            code=QUARANTINE_NETPOL_NAME_INVALID_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}NetworkPolicy.metadata.name inválido "
                                f"({netpol_name!r}); esperado identificador DNS-1123 não vazio."
                            ),
                        )
                    )
                netpol_ns = netpol_meta.get("namespace") if isinstance(netpol_meta, dict) else None
                target_ns = (
                    target_entry.get("namespace") if isinstance(target_entry, dict) else None
                )
                if (
                    not isinstance(netpol_ns, str)
                    or not netpol_ns.strip()
                    or not isinstance(target_ns, str)
                    or not target_ns.strip()
                    or netpol_ns != target_ns
                ):
                    findings.append(
                        VerificationFinding(
                            code=QUARANTINE_NETPOL_NAMESPACE_MISMATCH_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}NetworkPolicy.metadata.namespace ({netpol_ns!r}) "
                                f"diverge de target.namespace ({target_ns!r})."
                            ),
                        )
                    )

                spec = netpol.get("spec")
                if not isinstance(spec, dict):
                    findings.append(
                        VerificationFinding(
                            code=QUARANTINE_NETPOL_SELECTOR_INVALID_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}NetworkPolicy de quarentena deve declarar objeto "
                                "'spec' válido com podSelector de quarentena."
                            ),
                        )
                    )
                else:
                    expected_match_labels = {QUARANTINE_LABEL_KEY: QUARANTINE_LABEL_VALUE}
                    pod_selector = spec.get("podSelector")
                    match_labels = (
                        pod_selector.get("matchLabels") if isinstance(pod_selector, dict) else None
                    )
                    if (
                        not isinstance(pod_selector, dict)
                        or set(pod_selector.keys())
                        != QUARANTINE_NETWORK_POLICY_POD_SELECTOR_ALLOWED_KEYS
                        or not isinstance(match_labels, dict)
                        or match_labels != expected_match_labels
                    ):
                        findings.append(
                            VerificationFinding(
                                code=QUARANTINE_NETPOL_SELECTOR_INVALID_CODE,
                                path=rel,
                                message=(
                                    f"{context_prefix}NetworkPolicy de quarentena deve definir "
                                    f"spec.podSelector.matchLabels={expected_match_labels!r} "
                                    f"(obtido: {pod_selector!r})."
                                ),
                            )
                        )
                    raw_policy_types = spec.get("policyTypes")
                    policy_types = (
                        set(raw_policy_types) if isinstance(raw_policy_types, list) else set()
                    )
                    if not {"Ingress", "Egress"}.issubset(policy_types):
                        findings.append(
                            VerificationFinding(
                                code="QUARANTINE_NETPOL_POLICY_TYPES",
                                path=rel,
                                message=(
                                    f"{context_prefix}NetworkPolicy de quarentena deve incluir "
                                    "policyTypes Ingress e Egress."
                                ),
                            )
                        )
                    if spec.get("ingress") != [] or spec.get("egress") != []:
                        findings.append(
                            VerificationFinding(
                                code="QUARANTINE_NETPOL_NOT_TOTAL_ISOLATION",
                                path=rel,
                                message=(
                                    f"{context_prefix}NetworkPolicy de quarentena deve impor "
                                    "ingress: [] e egress: []."
                                ),
                            )
                        )

    effective_alertname = (
        alert_meta.get("alertname") if isinstance(alert_meta, dict) else None
    ) or entry.get("alertname")
    effective_category = (
        alert_meta.get("category") if isinstance(alert_meta, dict) else None
    ) or entry.get("category")
    meta_node_name = (
        (alert_meta.get("k8s_node_name") or alert_meta.get("node"))
        if isinstance(alert_meta, dict)
        else None
    )
    target_node_name = (
        (target_entry.get("node_name") or target_entry.get("node"))
        if isinstance(target_entry, dict)
        else None
    )
    expected_node_name = (
        meta_node_name.strip()
        if isinstance(meta_node_name, str) and meta_node_name.strip()
        else (
            target_node_name.strip()
            if isinstance(target_node_name, str) and target_node_name.strip()
            else ""
        )
    )
    requires_host_isolation = target_scope == AlertTargetScope.HOST_ENDPOINT.value or (
        (
            effective_alertname in HOST_ISOLATION_ALERTNAMES
            or effective_category in HOST_ISOLATION_CATEGORIES
        )
        and bool(expected_node_name)
    )
    _verify_host_isolation_and_ccnp(
        entry,
        findings,
        mode=mode,
        rel=rel,
        entry_path_prefix=entry_path_prefix,
        context_prefix=context_prefix,
        requires_host_isolation=requires_host_isolation,
        expected_node_name=expected_node_name,
    )

    if target_scope not in {
        AlertTargetScope.TENANT.value,
        AlertTargetScope.HOST_ENDPOINT.value,
    } and (mode == "runtime" or target_scope == AlertTargetScope.RUNTIME_INSTANCE.value):
        runtime_halt = entry.get("runtime_halt")
        if not isinstance(runtime_halt, dict) or runtime_halt.get("emergency_halt") is not True:
            findings.append(
                VerificationFinding(
                    code="RUNTIME_HALT_MISSING",
                    path=rel,
                    message=(
                        f"{context_prefix}Plano em modo runtime/runtime_instance deve registrar "
                        "emergency.halt=true."
                    ),
                )
            )
        else:
            expected_trace = "L5" if requires_l5 else None
            rh_trace = runtime_halt.get("trace_level")
            if rh_trace not in {"L4", "L5"} or (expected_trace and rh_trace != expected_trace):
                findings.append(
                    VerificationFinding(
                        code=L5_TRACE_LEVEL_INVALID_CODE,
                        path=rel,
                        message=(
                            f"{context_prefix}runtime_halt.trace_level inválido ({rh_trace!r}); "
                            f"esperado {expected_trace or 'L4/L5'}."
                        ),
                    )
                )
            if runtime_halt.get("audit_anchor") != AUDIT_ANCHOR_FS_H5_V1:
                findings.append(
                    VerificationFinding(
                        code=L5_AUDIT_ANCHOR_MISSING_CODE,
                        path=rel,
                        message=(
                            f"{context_prefix}runtime_halt.audit_anchor deve ser '{AUDIT_ANCHOR_FS_H5_V1}' "
                            f"(obtido: {runtime_halt.get('audit_anchor')!r})."
                        ),
                    )
                )
            session_revocation_action = runtime_halt.get("session_revocation_action")
            if (
                not isinstance(session_revocation_action, str)
                or session_revocation_action != RUNTIME_SESSION_REVOCATION_ACTION
            ):
                findings.append(
                    VerificationFinding(
                        code=RUNTIME_HALT_SESSION_REVOCATION_INVALID_CODE,
                        path=rel,
                        message=(
                            f"{context_prefix}runtime_halt.session_revocation_action inválido "
                            f"({session_revocation_action!r}); esperado "
                            f"'{RUNTIME_SESSION_REVOCATION_ACTION}'."
                        ),
                    )
                )
            expected_instance = (
                target_entry.get("instance")
                if isinstance(target_entry, dict) and isinstance(target_entry.get("instance"), str)
                else ""
            )
            rh_target_instance = runtime_halt.get("target_instance")
            if target_scope == AlertTargetScope.RUNTIME_INSTANCE.value:
                if (
                    not isinstance(rh_target_instance, str)
                    or not rh_target_instance.strip()
                    or not expected_instance.strip()
                    or rh_target_instance != expected_instance
                ):
                    findings.append(
                        VerificationFinding(
                            code=RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}runtime_halt.target_instance "
                                f"({rh_target_instance!r}) diverge de target.instance "
                                f"({expected_instance!r})."
                            ),
                        )
                    )
            elif rh_target_instance is not None and (
                not isinstance(rh_target_instance, str) or rh_target_instance != expected_instance
            ):
                findings.append(
                    VerificationFinding(
                        code=RUNTIME_HALT_TARGET_INSTANCE_MISMATCH_CODE,
                        path=rel,
                        message=(
                            f"{context_prefix}runtime_halt.target_instance "
                            f"({rh_target_instance!r}) diverge de target.instance "
                            f"({expected_instance!r})."
                        ),
                    )
                )
            if mode == "runtime":
                rh_planned_only = runtime_halt.get("planned_only")
                if rh_planned_only is not False:
                    findings.append(
                        VerificationFinding(
                            code=RUNTIME_HALT_PLANNED_ONLY_IN_RUNTIME_CODE,
                            path=rel,
                            message=(
                                f"{context_prefix}runtime_halt.planned_only deve ser False em "
                                f"mode='runtime' (obtido: {rh_planned_only!r})."
                            ),
                        )
                    )
            _verify_v1_h5_integrity_check(
                runtime_halt.get("v1_h5_integrity_check"),
                require_mandatory=requires_l5,
                path=rel,
                context_label=f"{context_prefix}runtime_halt",
                findings=findings,
            )

    if requires_l5:
        if entry.get("trace_level") != "L5":
            findings.append(
                VerificationFinding(
                    code=L5_TRACE_LEVEL_INVALID_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Plano de contenção obrigatória TRACE L5 deve registrar "
                        f"trace_level='L5' (obtido: {entry.get('trace_level')!r})."
                    ),
                )
            )
        if entry.get("audit_anchor") != AUDIT_ANCHOR_FS_H5_V1:
            findings.append(
                VerificationFinding(
                    code=L5_AUDIT_ANCHOR_MISSING_CODE,
                    path=rel,
                    message=(
                        f"{context_prefix}Plano de contenção obrigatória TRACE L5 deve registrar "
                        f"audit_anchor='{AUDIT_ANCHOR_FS_H5_V1}' "
                        f"(obtido: {entry.get('audit_anchor')!r})."
                    ),
                )
            )
        _verify_v1_h5_integrity_check(
            entry.get("v1_h5_integrity_check"),
            require_mandatory=True,
            path=rel,
            context_label=f"{context_prefix}quarantine-plan.json (TRACE L5)",
            findings=findings,
        )
    elif "v1_h5_integrity_check" in entry and entry.get("v1_h5_integrity_check") is not None:
        _verify_v1_h5_integrity_check(
            entry.get("v1_h5_integrity_check"),
            require_mandatory=False,
            path=rel,
            context_label=f"{context_prefix}quarantine-plan.json",
            findings=findings,
        )


def _verify_quarantine_plan(
    plan: dict[str, Any],
    findings: list[VerificationFinding],
    *,
    alert_meta: dict[str, Any] | None = None,
    additional_alerts_meta: list[dict[str, Any]] | None = None,
    firing_alerts_count: int | None = None,
    secondary_alertnames: list[str] | None = None,
) -> None:
    rel = "quarantine-plan.json"
    schema_version = plan.get("schema_version")
    if (
        schema_version is not None
        and schema_version not in SUPPORTED_QUARANTINE_PLAN_SCHEMA_VERSIONS
    ):
        findings.append(
            VerificationFinding(
                code=QUARANTINE_SCHEMA_VERSION_INVALID_CODE,
                path=rel,
                message=(
                    f"schema_version inválido em quarantine-plan.json: {schema_version!r} "
                    f"(suportados: {sorted(SUPPORTED_QUARANTINE_PLAN_SCHEMA_VERSIONS)})."
                ),
            )
        )

    mode = plan.get("mode")
    if mode not in {"dry-run", "kubernetes", "runtime"}:
        findings.append(
            VerificationFinding(
                code="QUARANTINE_INVALID_MODE",
                path=rel,
                message=f"Modo de quarentena inválido: {mode!r}.",
            )
        )

    _verify_target_containment_entry(
        plan,
        findings,
        mode=mode,
        rel=rel,
        alert_meta=alert_meta,
    )

    additional_targets = plan.get("additional_targets")
    if additional_targets is not None and not isinstance(additional_targets, list):
        findings.append(
            VerificationFinding(
                code=ADDITIONAL_TARGET_INVALID_CODE,
                path=rel,
                message=(
                    "Campo 'additional_targets' em quarantine-plan.json deve ser uma lista "
                    f"(obtido: {type(additional_targets).__name__})."
                ),
            )
        )
        additional_targets = []

    additional_meta_by_key: dict[tuple[str, str, str], dict[str, Any]] = {}
    if isinstance(additional_alerts_meta, list):
        for item in additional_alerts_meta:
            if isinstance(item, dict):
                additional_meta_by_key[_alert_meta_target_key(item)] = item

    covered_additional_keys: set[tuple[str, str, str]] = set()
    if isinstance(additional_targets, list):
        for idx, item in enumerate(additional_targets):
            if not isinstance(item, dict):
                findings.append(
                    VerificationFinding(
                        code=ADDITIONAL_TARGET_INVALID_CODE,
                        path=rel,
                        message=f"additional_targets[{idx}] deve ser um objeto JSON válido.",
                    )
                )
                continue
            _check_closed_keys(
                item,
                QUARANTINE_PLAN_ADDITIONAL_TARGET_ALLOWED_KEYS,
                f"{rel}:additional_targets[{idx}]",
                findings,
            )
            item_key = _plan_entry_target_key(item)
            covered_additional_keys.add(item_key)
            _verify_target_containment_entry(
                item,
                findings,
                mode=mode,
                rel=rel,
                alert_meta=additional_meta_by_key.get(item_key),
                context_prefix=f"additional_targets[{idx}]: ",
            )

    if additional_meta_by_key:
        missing_keys = sorted(set(additional_meta_by_key) - covered_additional_keys)
        if missing_keys:
            findings.append(
                VerificationFinding(
                    code=ADDITIONAL_TARGETS_MISSING_CODE,
                    path=rel,
                    message=(
                        "quarantine-plan.json omitiu ações de contenção em 'additional_targets' "
                        f"para alvos firing secundários declarados em incident-metadata.json: {missing_keys!r}."
                    ),
                )
            )

    expected_secondary_names = (
        len(secondary_alertnames) if isinstance(secondary_alertnames, list) else 0
    )
    has_multi_firing_signal = (
        isinstance(firing_alerts_count, int)
        and not isinstance(firing_alerts_count, bool)
        and firing_alerts_count > 1
    ) or expected_secondary_names > 0
    if has_multi_firing_signal and (
        not covered_additional_keys
        or (
            expected_secondary_names > 0 and len(covered_additional_keys) < expected_secondary_names
        )
    ):
        findings.append(
            VerificationFinding(
                code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                path=rel,
                message=(
                    "quarantine-plan.json não cobre os alvos secundários esperados em "
                    f"'additional_targets' (firing_alerts_count={firing_alerts_count!r}, "
                    f"secondary_alertnames={secondary_alertnames!r}, "
                    f"cobertos={len(covered_additional_keys)})."
                ),
            )
        )


def _validate_alert_meta_dict(
    alert_obj: Any,
    *,
    field_label: str,
    findings: list[VerificationFinding],
) -> dict[str, Any] | None:
    """Valida fail-closed o objeto de alerta em ``incident-metadata.json``."""
    rel = "incident-metadata.json"
    if not isinstance(alert_obj, dict) or not alert_obj:
        findings.append(
            VerificationFinding(
                code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                path=rel,
                message=(
                    f"Campo obrigatório '{field_label}' ausente, nulo ou vazio em "
                    "incident-metadata.json."
                ),
            )
        )
        return None

    _check_closed_keys(alert_obj, ALERT_META_ALLOWED_KEYS, f"{rel}:{field_label}", findings)

    if "tripwire" in alert_obj:
        tripwire_val = alert_obj.get("tripwire")
        if not isinstance(tripwire_val, str) or tripwire_val not in VALID_TRIPWIRE_IDS:
            findings.append(
                VerificationFinding(
                    code=INVALID_TRIPWIRE_CODE,
                    path=rel,
                    message=(
                        f"Campo '{field_label}.tripwire' inválido em incident-metadata.json: "
                        f"{tripwire_val!r} (permitidos: {sorted(VALID_TRIPWIRE_IDS)})."
                    ),
                )
            )

    alertname = alert_obj.get("alertname")
    severity = alert_obj.get("severity")
    severity_level = alert_obj.get("severity_level")
    if (
        not isinstance(alertname, str)
        or not alertname.strip()
        or not isinstance(severity, str)
        or severity.strip().lower() not in SEVERITY_TO_SEV_LEVEL
        or not isinstance(severity_level, str)
        or severity_level.strip().upper() not in PLAYBOOK_CONTAINMENT_CEILING_SECONDS
    ):
        findings.append(
            VerificationFinding(
                code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                path=rel,
                message=(
                    f"Campo '{field_label}' em incident-metadata.json deve declarar "
                    "'alertname', 'severity' e 'severity_level' válidos."
                ),
            )
        )
        return None

    target_scope = alert_obj.get("target_scope", AlertTargetScope.KUBERNETES_POD.value)
    valid_scopes = {
        AlertTargetScope.KUBERNETES_POD.value,
        AlertTargetScope.HOST_ENDPOINT.value,
        AlertTargetScope.RUNTIME_INSTANCE.value,
        AlertTargetScope.TENANT.value,
    }
    if not isinstance(target_scope, str) or target_scope not in valid_scopes:
        findings.append(
            VerificationFinding(
                code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                path=rel,
                message=(
                    f"Campo '{field_label}.target_scope' inválido em incident-metadata.json: "
                    f"{target_scope!r}."
                ),
            )
        )
        return None

    if "k8s_node_name" in alert_obj:
        node_val = alert_obj.get("k8s_node_name")
        if not isinstance(node_val, str):
            findings.append(
                VerificationFinding(
                    code=HOST_NODE_NAME_INVALID,
                    path=rel,
                    message=(
                        f"Campo '{field_label}.k8s_node_name' inválido em incident-metadata.json: "
                        f"{node_val!r}."
                    ),
                )
            )
            return None
        if node_val.strip():
            try:
                _validate_k8s_node_name(node_val)
            except ValueError as exc:
                findings.append(
                    VerificationFinding(
                        code=HOST_NODE_NAME_INVALID,
                        path=rel,
                        message=f"Campo '{field_label}.k8s_node_name' inválido: {exc}",
                    )
                )
                return None

    if target_scope == AlertTargetScope.KUBERNETES_POD.value:
        ns_val = alert_obj.get("k8s_ns_name")
        pod_val = alert_obj.get("k8s_pod_name")
        if (
            not isinstance(ns_val, str)
            or not ns_val.strip()
            or not isinstance(pod_val, str)
            or not pod_val.strip()
        ):
            findings.append(
                VerificationFinding(
                    code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                    path=rel,
                    message=(
                        f"Campo '{field_label}' em escopo 'kubernetes_pod' deve declarar "
                        "'k8s_ns_name' e 'k8s_pod_name' não vazios."
                    ),
                )
            )
            return None
    elif target_scope == AlertTargetScope.HOST_ENDPOINT.value:
        node_val = alert_obj.get("k8s_node_name")
        if not isinstance(node_val, str) or not node_val.strip():
            findings.append(
                VerificationFinding(
                    code=HOST_NODE_NAME_INVALID,
                    path=rel,
                    message=(
                        f"Campo '{field_label}' em escopo 'host_endpoint' deve declarar "
                        "'k8s_node_name' RFC 1123 não vazio."
                    ),
                )
            )
            return None
        try:
            _validate_k8s_node_name(node_val)
        except ValueError as exc:
            findings.append(
                VerificationFinding(
                    code=HOST_NODE_NAME_INVALID,
                    path=rel,
                    message=f"Campo '{field_label}.k8s_node_name' inválido: {exc}",
                )
            )
            return None
    elif target_scope == AlertTargetScope.TENANT.value:
        tenant_val = alert_obj.get("tenant_id")
        if not isinstance(tenant_val, str) or not tenant_val.strip():
            findings.append(
                VerificationFinding(
                    code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                    path=rel,
                    message=(
                        f"Campo '{field_label}' em escopo 'tenant' deve declarar "
                        "'tenant_id' não vazio."
                    ),
                )
            )
            return None
    elif target_scope == AlertTargetScope.RUNTIME_INSTANCE.value:
        inst_val = alert_obj.get("instance")
        ns_val = alert_obj.get("k8s_ns_name")
        pod_val = alert_obj.get("k8s_pod_name")
        has_instance = isinstance(inst_val, str) and bool(inst_val.strip())
        has_runtime_fallback = (
            isinstance(ns_val, str)
            and bool(ns_val.strip())
            and isinstance(pod_val, str)
            and bool(pod_val.strip())
        )
        if not has_instance and not has_runtime_fallback:
            findings.append(
                VerificationFinding(
                    code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                    path=rel,
                    message=(
                        f"Campo '{field_label}' em escopo 'runtime_instance' deve declarar "
                        "'instance' ou alvo runtime válido."
                    ),
                )
            )
            return None

    if "node" in alert_obj:
        node_val = alert_obj.get("node")
        if not isinstance(node_val, str) or not _K8S_NODE_NAME_RE.fullmatch(node_val):
            findings.append(
                VerificationFinding(
                    code=HOST_ISOLATION_NODE_MISMATCH_CODE,
                    path=rel,
                    message=(
                        f"Campo '{field_label}.node' inválido em incident-metadata.json: "
                        f"{node_val!r}."
                    ),
                )
            )

    return alert_obj


def _reconcile_multi_target_metadata(
    metadata_doc: dict[str, Any],
    findings: list[VerificationFinding],
) -> tuple[list[dict[str, Any]], int | None, list[str] | None]:
    """Reconcilia firing_alerts_count, secondary_alertnames e additional_alerts (fail-closed)."""
    rel = "incident-metadata.json"
    firing_count: int | None = None
    if "firing_alerts_count" in metadata_doc:
        raw_count = metadata_doc.get("firing_alerts_count")
        if isinstance(raw_count, bool) or not isinstance(raw_count, int) or raw_count < 1:
            findings.append(
                VerificationFinding(
                    code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                    path=rel,
                    message=(
                        "Campo 'firing_alerts_count' em incident-metadata.json deve ser inteiro >= 1 "
                        f"(obtido: {raw_count!r})."
                    ),
                )
            )
        else:
            firing_count = raw_count

    secondary_names: list[str] | None = None
    if "secondary_alertnames" in metadata_doc:
        raw_names = metadata_doc.get("secondary_alertnames")
        if not isinstance(raw_names, list) or any(
            not isinstance(name, str) or not name.strip() for name in raw_names
        ):
            findings.append(
                VerificationFinding(
                    code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                    path=rel,
                    message=(
                        "Campo 'secondary_alertnames' em incident-metadata.json deve ser lista de "
                        f"nomes de alerta não vazios (obtido: {raw_names!r})."
                    ),
                )
            )
        else:
            secondary_names = [name.strip() for name in raw_names]

    additional_alerts: list[dict[str, Any]] = []
    if "additional_alerts" in metadata_doc:
        raw_additional = metadata_doc.get("additional_alerts")
        if not isinstance(raw_additional, list):
            findings.append(
                VerificationFinding(
                    code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                    path=rel,
                    message=(
                        "Campo 'additional_alerts' em incident-metadata.json deve ser uma lista "
                        f"(obtido: {type(raw_additional).__name__})."
                    ),
                )
            )
        else:
            for idx, item in enumerate(raw_additional):
                validated_item = _validate_alert_meta_dict(
                    item,
                    field_label=f"additional_alerts[{idx}]",
                    findings=findings,
                )
                if validated_item is not None:
                    additional_alerts.append(validated_item)

    actual_secondary_names = [str(item.get("alertname", "")).strip() for item in additional_alerts]
    if secondary_names is not None and secondary_names != actual_secondary_names:
        findings.append(
            VerificationFinding(
                code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                path=rel,
                message=(
                    "Divergência entre 'secondary_alertnames' e 'additional_alerts' em "
                    f"incident-metadata.json (secondary_alertnames={secondary_names!r}, "
                    f"additional_alerts={actual_secondary_names!r})."
                ),
            )
        )

    if firing_count is not None:
        if firing_count < 1 + len(additional_alerts):
            findings.append(
                VerificationFinding(
                    code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                    path=rel,
                    message=(
                        f"firing_alerts_count ({firing_count}) é menor que 1 + len(additional_alerts) "
                        f"({1 + len(additional_alerts)}) em incident-metadata.json."
                    ),
                )
            )
        elif firing_count > 1 and not additional_alerts:
            findings.append(
                VerificationFinding(
                    code=MULTI_TARGET_COUNT_MISMATCH_CODE,
                    path=rel,
                    message=(
                        f"firing_alerts_count={firing_count} declarado em incident-metadata.json "
                        "sem alvos secundários em 'additional_alerts' (possível supressão multi-alvo)."
                    ),
                )
            )

    return additional_alerts, firing_count, secondary_names


def _expected_playbook_ceiling_for_alerts(
    alert_meta: dict[str, Any] | None,
    additional_alerts_meta: list[dict[str, Any]] | None,
    findings: list[VerificationFinding],
) -> float | None:
    """Computa o teto autoritativo de contenção a partir de incident-metadata.json (fail-closed)."""
    alerts: list[dict[str, Any]] = []
    if isinstance(alert_meta, dict):
        alerts.append(alert_meta)
    if isinstance(additional_alerts_meta, list):
        alerts.extend(item for item in additional_alerts_meta if isinstance(item, dict))
    if not alerts:
        if not any(f.code == INCIDENT_METADATA_ALERT_MISSING_CODE for f in findings):
            findings.append(
                VerificationFinding(
                    code=INCIDENT_METADATA_ALERT_MISSING_CODE,
                    path="incident-metadata.json",
                    message=(
                        "Metadados de alerta ausentes para cálculo do teto MTTR; aplicando piso "
                        "fail-closed SEV-1 (300.0s)."
                    ),
                )
            )
        return PLAYBOOK_CONTAINMENT_CEILING_SECONDS["SEV-1"]

    strictest_ceiling: float | None = None
    for item in alerts:
        meta_alertname = str(item.get("alertname", "")).strip()
        meta_severity = str(item.get("severity", "")).strip().lower()
        meta_category = str(item.get("category", "")).strip()
        raw_meta_tripwire = item.get("tripwire")
        meta_tripwire = (
            raw_meta_tripwire.strip().upper() if isinstance(raw_meta_tripwire, str) else ""
        )
        expected_sev = _resolve_effective_severity_level(
            alertname=meta_alertname,
            severity=meta_severity,
            category=meta_category,
            tripwire=meta_tripwire,
        )
        recorded_sev = str(item.get("severity_level", "")).strip().upper()
        if _requires_l5_alert_meta(item):
            item_ceiling = PLAYBOOK_CONTAINMENT_CEILING_SECONDS["SEV-1"]
            if recorded_sev != "SEV-1":
                findings.append(
                    VerificationFinding(
                        code=L5_SEVERITY_FLOOR_VIOLATION_CODE,
                        path="incident-metadata.json",
                        message=(
                            f"Alerta obrigatório TRACE L5 ({item.get('alertname')!r}, "
                            f"category={item.get('category')!r}, "
                            f"tripwire={item.get('tripwire')!r}) viola piso SEV-1 "
                            f"(severity_level={item.get('severity_level')!r})."
                        ),
                    )
                )
            if meta_severity not in MANDATORY_L5_SEVERITIES:
                findings.append(
                    VerificationFinding(
                        code=L5_SEVERITY_FLOOR_VIOLATION_CODE,
                        path="incident-metadata.json",
                        message=(
                            f"Alerta obrigatório TRACE L5 ({item.get('alertname')!r}, "
                            f"category={item.get('category')!r}, "
                            f"tripwire={item.get('tripwire')!r}) viola piso de severidade L5 "
                            f"(severity={item.get('severity')!r}; "
                            f"permitidos: {sorted(MANDATORY_L5_SEVERITIES)})."
                        ),
                    )
                )
        else:
            expected_item_ceiling = PLAYBOOK_CONTAINMENT_CEILING_SECONDS.get(expected_sev, 300.0)
            if recorded_sev in PLAYBOOK_CONTAINMENT_CEILING_SECONDS:
                item_ceiling = min(
                    expected_item_ceiling,
                    PLAYBOOK_CONTAINMENT_CEILING_SECONDS[recorded_sev],
                )
            else:
                item_ceiling = expected_item_ceiling

        if recorded_sev and recorded_sev != expected_sev:
            findings.append(
                VerificationFinding(
                    code=TIMELINE_SEVERITY_MISMATCH_CODE,
                    path="timeline.json",
                    message=(
                        f"severity_level registrado ({recorded_sev!r}) diverge da severidade "
                        f"canônica esperada ({expected_sev!r}) para '{meta_alertname}'."
                    ),
                )
            )

        strictest_ceiling = (
            item_ceiling if strictest_ceiling is None else min(strictest_ceiling, item_ceiling)
        )
    return strictest_ceiling


def _verify_timeline(
    timeline: dict[str, Any],
    findings: list[VerificationFinding],
    *,
    max_mttr_seconds: float | None = None,
    alert_meta: dict[str, Any] | None = None,
    additional_alerts_meta: list[dict[str, Any]] | None = None,
) -> None:
    rel = "timeline.json"
    required_ts = ("detected_at", "alerted_at", "contained_at")
    parsed_ts: dict[str, datetime] = {}
    for field in required_ts:
        raw = timeline.get(field)
        try:
            parsed_ts[field] = parse_utc_timestamp(raw)  # type: ignore[arg-type]
        except ValueError as exc:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_INVALID_TIMESTAMP",
                    path=rel,
                    message=f"Campo '{field}' inválido: {exc}",
                )
            )

    mttd = timeline.get("mttd_seconds")
    mttr = timeline.get("mttr_containment_seconds")
    ceiling = timeline.get(
        "playbook_containment_ceiling_seconds",
        timeline.get("playbook_mttr_ceiling_seconds"),
    )
    legacy_ceiling = timeline.get("playbook_mttr_ceiling_seconds")
    for field_name, val in (
        ("mttd_seconds", mttd),
        ("mttr_containment_seconds", mttr),
        ("playbook_mttr_ceiling_seconds", ceiling),
    ):
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            findings.append(
                VerificationFinding(
                    code="TIMELINE_INVALID_METRIC",
                    path=rel,
                    message=f"Métrica '{field_name}' deve ser número não-negativo (obtido: {val!r}).",
                )
            )
        elif not math.isfinite(val):
            findings.append(
                VerificationFinding(
                    code=FORENSIC_NON_FINITE_NUMBER_CODE,
                    path=rel,
                    message=f"Métrica '{field_name}' deve ser número finito (obtido: {val!r}).",
                )
            )
        elif val < 0:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_INVALID_METRIC",
                    path=rel,
                    message=f"Métrica '{field_name}' deve ser número não-negativo (obtido: {val!r}).",
                )
            )

    mttd_finite = (
        isinstance(mttd, (int, float)) and not isinstance(mttd, bool) and math.isfinite(mttd)
    )
    mttr_finite = (
        isinstance(mttr, (int, float)) and not isinstance(mttr, bool) and math.isfinite(mttr)
    )
    ceiling_finite = (
        isinstance(ceiling, (int, float))
        and not isinstance(ceiling, bool)
        and math.isfinite(ceiling)
    )
    legacy_ceiling_finite = (
        isinstance(legacy_ceiling, (int, float))
        and not isinstance(legacy_ceiling, bool)
        and math.isfinite(legacy_ceiling)
    )

    if len(parsed_ts) == 3 and mttd_finite and mttr_finite:
        expected_mttd = round(
            (parsed_ts["alerted_at"] - parsed_ts["detected_at"]).total_seconds(), 3
        )
        expected_mttr = round(
            (parsed_ts["contained_at"] - parsed_ts["alerted_at"]).total_seconds(), 3
        )
        if expected_mttd < 0 or abs(expected_mttd - float(mttd)) > 0.5:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_MTTD_MISMATCH",
                    path=rel,
                    message=(
                        f"mttd_seconds ({mttd}) diverge dos timestamps UTC "
                        f"(esperado {expected_mttd})."
                    ),
                )
            )
        if expected_mttr < 0 or abs(expected_mttr - float(mttr)) > 0.5:
            findings.append(
                VerificationFinding(
                    code="TIMELINE_MTTR_MISMATCH",
                    path=rel,
                    message=(
                        f"mttr_containment_seconds ({mttr}) diverge dos timestamps UTC "
                        f"(esperado {expected_mttr})."
                    ),
                )
            )

    if max_mttr_seconds is not None and (
        isinstance(max_mttr_seconds, bool)
        or not isinstance(max_mttr_seconds, (int, float))
        or not math.isfinite(max_mttr_seconds)
    ):
        findings.append(
            VerificationFinding(
                code=FORENSIC_NON_FINITE_NUMBER_CODE,
                path=rel,
                message=f"Parâmetro 'max_mttr_seconds' deve ser número finito (obtido: {max_mttr_seconds!r}).",
            )
        )
        max_mttr_seconds = None

    expected_playbook_ceiling = _expected_playbook_ceiling_for_alerts(
        alert_meta,
        additional_alerts_meta,
        findings,
    )
    if expected_playbook_ceiling is not None:
        declared_ceilings = []
        if ceiling_finite:
            declared_ceilings.append(float(ceiling))
        if legacy_ceiling_finite:
            declared_ceilings.append(float(legacy_ceiling))
        if declared_ceilings and max(declared_ceilings) > expected_playbook_ceiling:
            findings.append(
                VerificationFinding(
                    code=TIMELINE_CEILING_INFLATED_CODE,
                    path=rel,
                    message=(
                        f"Teto MTTR auto-declarado ({max(declared_ceilings)}s) excede o teto "
                        f"autoritativo do playbook ({expected_playbook_ceiling}s) para a severidade do incidente."
                    ),
                )
            )

    within_sla = timeline.get("within_mttr_sla")
    within_sla_is_bool = isinstance(within_sla, bool)
    if not within_sla_is_bool:
        findings.append(
            VerificationFinding(
                code=TIMELINE_SLA_FLAG_MISMATCH_CODE,
                path=rel,
                message=(
                    "Campo 'within_mttr_sla' em timeline.json deve ser booleano "
                    f"(obtido: {within_sla!r})."
                ),
            )
        )

    if mttr_finite:
        effective_ceiling: float | None = None
        if ceiling_finite:
            effective_ceiling = float(ceiling)
        if expected_playbook_ceiling is not None:
            effective_ceiling = (
                min(effective_ceiling, expected_playbook_ceiling)
                if effective_ceiling is not None
                else expected_playbook_ceiling
            )
        if max_mttr_seconds is not None:
            effective_ceiling = (
                min(effective_ceiling, max_mttr_seconds)
                if effective_ceiling is not None
                else max_mttr_seconds
            )
        if effective_ceiling is not None:
            expected_within_sla = float(mttr) <= effective_ceiling
            if not expected_within_sla:
                findings.append(
                    VerificationFinding(
                        code="MTTR_SLA_EXCEEDED",
                        path=rel,
                        message=(
                            f"mttr_containment_seconds ({mttr}s) excede o teto do playbook "
                            f"({effective_ceiling}s)."
                        ),
                    )
                )
            if within_sla_is_bool and within_sla is not expected_within_sla:
                findings.append(
                    VerificationFinding(
                        code=TIMELINE_SLA_FLAG_MISMATCH_CODE,
                        path=rel,
                        message=(
                            f"Campo 'within_mttr_sla' ({within_sla!r}) diverge da avaliação "
                            f"mttr ({mttr}s) <= teto efetivo ({effective_ceiling}s) "
                            f"(esperado: {expected_within_sla!r})."
                        ),
                    )
                )


def _verify_process_socket_snapshot(
    snapshot: dict[str, Any],
    findings: list[VerificationFinding],
    *,
    alert_meta: dict[str, Any] | None = None,
) -> None:
    """Valida em modo fail-closed o contrato F0.1 e alvo de ``process-socket-snapshot.json``."""
    rel = "process-socket-snapshot.json"
    _check_closed_keys(snapshot, PROCESS_SOCKET_SNAPSHOT_ALLOWED_KEYS, rel, findings)

    if snapshot.get("schema_version") != SCHEMA_VERSION:
        findings.append(
            VerificationFinding(
                code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                path=rel,
                message=(
                    f"Campo 'schema_version' inválido em {rel}: {snapshot.get('schema_version')!r} "
                    f"(esperado: {SCHEMA_VERSION!r})."
                ),
            )
        )

    source = snapshot.get("source")
    if not isinstance(source, str) or not source.strip():
        findings.append(
            VerificationFinding(
                code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                path=rel,
                message=f"Campo 'source' em {rel} deve ser string não vazia (obtido: {source!r}).",
            )
        )

    captured_at = snapshot.get("captured_at")
    try:
        parse_utc_timestamp(captured_at)  # type: ignore[arg-type]
    except ValueError as exc:
        findings.append(
            VerificationFinding(
                code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                path=rel,
                message=f"Campo 'captured_at' inválido em {rel}: {exc}",
            )
        )

    if "host_pid" in snapshot:
        host_pid = snapshot.get("host_pid")
        if isinstance(host_pid, bool) or not isinstance(host_pid, int) or host_pid < 1:
            findings.append(
                VerificationFinding(
                    code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                    path=rel,
                    message=(
                        f"Campo 'host_pid' em {rel} deve ser inteiro positivo "
                        f"(obtido: {host_pid!r})."
                    ),
                )
            )

    valid_scopes = {
        AlertTargetScope.KUBERNETES_POD.value,
        AlertTargetScope.HOST_ENDPOINT.value,
        AlertTargetScope.RUNTIME_INSTANCE.value,
        AlertTargetScope.TENANT.value,
    }
    target = snapshot.get("target")
    if not isinstance(target, dict):
        findings.append(
            VerificationFinding(
                code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                path=rel,
                message=(
                    f"Campo 'target' em {rel} deve ser objeto JSON válido "
                    f"(obtido: {type(target).__name__})."
                ),
            )
        )
    else:
        _check_closed_keys(target, QUARANTINE_TARGET_ALLOWED_KEYS, f"{rel}:target", findings)
        snap_scope = target.get("scope")
        if not isinstance(snap_scope, str) or snap_scope not in valid_scopes:
            findings.append(
                VerificationFinding(
                    code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                    path=rel,
                    message=f"Campo 'target.scope' inválido em {rel}: {snap_scope!r}.",
                )
            )
        elif alert_meta is not None:
            expected_scope = str(
                alert_meta.get("target_scope") or AlertTargetScope.KUBERNETES_POD.value
            )
            snap_key = _target_identity_key_from_parts(
                snap_scope,
                namespace=str(target.get("namespace") or ""),
                pod=str(target.get("pod") or ""),
                node_name=str(target.get("node_name") or ""),
                instance=str(target.get("instance") or ""),
                tenant_id=str(target.get("tenant_id") or ""),
            )
            meta_key = _alert_meta_target_key(alert_meta)
            if snap_scope != expected_scope or snap_key != meta_key:
                findings.append(
                    VerificationFinding(
                        code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                        path=rel,
                        message=(
                            f"Alvo em {rel} ({snap_key!r}) diverge do alvo declarado em "
                            f"incident-metadata.json ({meta_key!r})."
                        ),
                    )
                )

    processes = snapshot.get("processes")
    if not isinstance(processes, list):
        findings.append(
            VerificationFinding(
                code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                path=rel,
                message=(
                    f"Campo 'processes' em {rel} deve ser uma lista "
                    f"(obtido: {type(processes).__name__})."
                ),
            )
        )
    else:
        for idx, proc in enumerate(processes):
            if not isinstance(proc, dict):
                findings.append(
                    VerificationFinding(
                        code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                        path=rel,
                        message=f"Item processes[{idx}] em {rel} deve ser objeto JSON válido.",
                    )
                )
                continue
            _check_closed_keys(
                proc,
                PROCESS_SOCKET_ENTRY_ALLOWED_KEYS,
                f"{rel}:processes[{idx}]",
                findings,
            )
            pid = proc.get("pid")
            if isinstance(pid, bool) or not isinstance(pid, int) or pid < 1:
                findings.append(
                    VerificationFinding(
                        code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                        path=rel,
                        message=(
                            f"Campo 'processes[{idx}].pid' em {rel} deve ser inteiro positivo "
                            f"(obtido: {pid!r})."
                        ),
                    )
                )
            cmdline = proc.get("cmdline")
            if not isinstance(cmdline, str) or not cmdline.strip():
                findings.append(
                    VerificationFinding(
                        code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                        path=rel,
                        message=(
                            f"Campo 'processes[{idx}].cmdline' em {rel} deve ser string não vazia "
                            f"(obtido: {cmdline!r})."
                        ),
                    )
                )
            if "user" in proc:
                user = proc.get("user")
                if not isinstance(user, str) or not user.strip():
                    findings.append(
                        VerificationFinding(
                            code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                            path=rel,
                            message=(
                                f"Campo 'processes[{idx}].user' em {rel} deve ser string não vazia "
                                f"(obtido: {user!r})."
                            ),
                        )
                    )

    sockets = snapshot.get("sockets")
    if not isinstance(sockets, list):
        findings.append(
            VerificationFinding(
                code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                path=rel,
                message=(
                    f"Campo 'sockets' em {rel} deve ser uma lista "
                    f"(obtido: {type(sockets).__name__})."
                ),
            )
        )
    else:
        for idx, sock in enumerate(sockets):
            if not isinstance(sock, dict):
                findings.append(
                    VerificationFinding(
                        code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                        path=rel,
                        message=f"Item sockets[{idx}] em {rel} deve ser objeto JSON válido.",
                    )
                )
                continue
            _check_closed_keys(
                sock,
                SOCKET_ENTRY_ALLOWED_KEYS,
                f"{rel}:sockets[{idx}]",
                findings,
            )
            for sock_field in ("proto", "local", "remote", "state"):
                sock_val = sock.get(sock_field)
                if not isinstance(sock_val, str) or not sock_val.strip():
                    findings.append(
                        VerificationFinding(
                            code=PROCESS_SOCKET_SNAPSHOT_INVALID_CODE,
                            path=rel,
                            message=(
                                f"Campo 'sockets[{idx}].{sock_field}' em {rel} deve ser string "
                                f"não vazia (obtido: {sock_val!r})."
                            ),
                        )
                    )


def verify_forensic_bundle(
    bundle_dir: Path,
    *,
    max_mttr_seconds: float | None = None,
    require_serious_incident_notification: bool = False,
) -> VerificationResult:
    """Valida em modo fail-closed integridade SHA-256, contrato e MTTR de um bundle forense."""
    findings: list[VerificationFinding] = []
    if not bundle_dir.is_dir():
        findings.append(
            VerificationFinding(
                code="BUNDLE_DIR_MISSING",
                path=str(bundle_dir),
                message="Diretório do bundle forense não existe.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    if bundle_dir.is_symlink():
        findings.append(
            VerificationFinding(
                code=BUNDLE_SYMLINK_FORBIDDEN_CODE,
                path=str(bundle_dir),
                message="Diretório do bundle forense não pode ser um symlink.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    sums_path = bundle_dir / SHA256SUMS_FILENAME
    if sums_path.is_symlink():
        findings.append(
            VerificationFinding(
                code=BUNDLE_SYMLINK_FORBIDDEN_CODE,
                path=SHA256SUMS_FILENAME,
                message="Manifesto obrigatório SHA256SUMS.json não pode ser um symlink.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))
    if not sums_path.is_file():
        findings.append(
            VerificationFinding(
                code="SHA256SUMS_MISSING",
                path=SHA256SUMS_FILENAME,
                message="Manifesto obrigatório SHA256SUMS.json ausente.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    sums_doc = _read_forensic_json_object(sums_path, SHA256SUMS_FILENAME, findings)
    if sums_doc is None:
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    _check_closed_keys(sums_doc, SHA256SUMS_ALLOWED_KEYS, SHA256SUMS_FILENAME, findings)

    if sums_doc.get("algorithm") != "sha256":
        findings.append(
            VerificationFinding(
                code="SHA256SUMS_INVALID_ALGORITHM",
                path=SHA256SUMS_FILENAME,
                message=f"Algoritmo inválido em SHA256SUMS.json: {sums_doc.get('algorithm')!r}.",
            )
        )

    bundle_files = sums_doc.get("bundle_files")
    if not isinstance(bundle_files, dict) or not bundle_files:
        findings.append(
            VerificationFinding(
                code="SHA256SUMS_EMPTY",
                path=SHA256SUMS_FILENAME,
                message="Campo 'bundle_files' ausente ou vazio em SHA256SUMS.json.",
            )
        )
        return VerificationResult(False, str(bundle_dir), 0, tuple(findings))

    expected_manifest_digest = hashlib.sha256(_canonical_json_bytes(bundle_files)).hexdigest()
    recorded_manifest_digest = sums_doc.get("manifest_digest_sha256")
    if recorded_manifest_digest != expected_manifest_digest:
        findings.append(
            VerificationFinding(
                code="MANIFEST_DIGEST_MISMATCH",
                path=SHA256SUMS_FILENAME,
                message="Resumo manifest_digest_sha256 não corresponde ao conteúdo de bundle_files.",
            )
        )

    for required_file in REQUIRED_BUNDLE_FILES:
        if required_file not in bundle_files:
            findings.append(
                VerificationFinding(
                    code="REQUIRED_FILE_OMITTED_FROM_MANIFEST",
                    path=required_file,
                    message=f"Arquivo obrigatório '{required_file}' omitido de SHA256SUMS.json.",
                )
            )

    actual_files: set[str] = set()
    disk_symlinks: set[str] = set()
    for path in sorted(bundle_dir.rglob("*")):
        rel = path.relative_to(bundle_dir).as_posix()
        if path.is_symlink():
            disk_symlinks.add(rel)
            continue
        if path.is_file() and rel != SHA256SUMS_FILENAME:
            actual_files.add(rel)
    manifest_files = set(bundle_files.keys())

    for unexpected_symlink in sorted(disk_symlinks - manifest_files):
        findings.append(
            VerificationFinding(
                code=BUNDLE_SYMLINK_FORBIDDEN_CODE,
                path=unexpected_symlink,
                message=f"Symlink proibido encontrado no diretório do bundle: '{unexpected_symlink}'.",
            )
        )

    for unexpected in sorted(actual_files - manifest_files):
        findings.append(
            VerificationFinding(
                code="UNTRACKED_BUNDLE_FILE",
                path=unexpected,
                message=f"Arquivo não rastreado em SHA256SUMS.json encontrado no bundle: '{unexpected}'.",
            )
        )

    verified_count = 0
    for rel_path, entry in sorted(bundle_files.items()):
        target = _resolve_bundle_member_path(bundle_dir, rel_path, findings=findings)
        if target is None:
            continue
        if not target.is_file():
            findings.append(
                VerificationFinding(
                    code="BUNDLE_FILE_MISSING",
                    path=rel_path,
                    message=f"Arquivo declarado em SHA256SUMS.json ausente do disco: '{rel_path}'.",
                )
            )
            continue

        if not isinstance(entry, dict):
            findings.append(
                VerificationFinding(
                    code="SHA256SUMS_INVALID_ENTRY",
                    path=rel_path,
                    message=f"Entrada inválida em SHA256SUMS.json para '{rel_path}'.",
                )
            )
            continue

        _check_closed_keys(
            entry,
            SHA256SUMS_FILE_ENTRY_ALLOWED_KEYS,
            f"{SHA256SUMS_FILENAME}:bundle_files[{rel_path}]",
            findings,
        )

        expected_sha = entry.get("sha256")
        expected_size = entry.get("size_bytes")
        if not isinstance(expected_sha, str) or not _SHA256_HEX_RE.match(expected_sha):
            findings.append(
                VerificationFinding(
                    code="SHA256SUMS_MALFORMED_HASH",
                    path=rel_path,
                    message=f"Hash SHA-256 malformado para '{rel_path}'.",
                )
            )
            continue

        actual_sha = compute_file_sha256(target)
        actual_size = target.stat().st_size
        if actual_sha != expected_sha or actual_size != expected_size:
            findings.append(
                VerificationFinding(
                    code="SHA256_MISMATCH",
                    path=rel_path,
                    message=(
                        f"Adulteração detectada em '{rel_path}': hash esperado {expected_sha} "
                        f"({expected_size} B), obtido {actual_sha} ({actual_size} B)."
                    ),
                )
            )
            continue

        try:
            text_content = target.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            text_content = ""
        leaked_kinds = find_leaked_secrets(text_content)
        if leaked_kinds:
            findings.append(
                VerificationFinding(
                    code="SECRET_LEAK_DETECTED",
                    path=rel_path,
                    message=(
                        f"Segredo literal detectado em '{rel_path}': {', '.join(leaked_kinds)}."
                    ),
                )
            )

        verified_count += 1

    metadata_doc: dict[str, Any] | None = None
    metadata_path = _resolve_bundle_member_path(bundle_dir, "incident-metadata.json")
    if metadata_path is not None and metadata_path.is_file():
        metadata_doc = _read_forensic_json_object(metadata_path, "incident-metadata.json", findings)
        if metadata_doc is not None:
            _check_closed_keys(
                metadata_doc,
                INCIDENT_METADATA_ALLOWED_KEYS,
                "incident-metadata.json",
                findings,
            )
        if (
            metadata_doc is not None
            and metadata_doc.get("preserve_evidence_before_termination") is not True
        ):
            findings.append(
                VerificationFinding(
                    code="EVIDENCE_PRESERVATION_FLAG_MISSING",
                    path="incident-metadata.json",
                    message="Metadados do incidente devem afirmar preserve_evidence_before_termination=true.",
                )
            )

    alert_meta: dict[str, Any] | None = None
    additional_alerts_meta: list[dict[str, Any]] | None = None
    firing_alerts_count: int | None = None
    secondary_alertnames: list[str] | None = None
    if metadata_doc is not None:
        alert_meta = _validate_alert_meta_dict(
            metadata_doc.get("alert"),
            field_label="alert",
            findings=findings,
        )
        additional_alerts_meta, firing_alerts_count, secondary_alertnames = (
            _reconcile_multi_target_metadata(metadata_doc, findings)
        )
        if metadata_doc.get("recovery_drill") is not None:
            _verify_recovery_drill(metadata_doc.get("recovery_drill"), findings)

    plan_doc: dict[str, Any] | None = None
    plan_path = _resolve_bundle_member_path(bundle_dir, "quarantine-plan.json")
    if plan_path is not None and plan_path.is_file():
        plan_doc = _read_forensic_json_object(plan_path, "quarantine-plan.json", findings)
        if plan_doc is not None:
            _check_closed_keys(
                plan_doc,
                QUARANTINE_PLAN_ALLOWED_KEYS,
                "quarantine-plan.json",
                findings,
            )
            _verify_quarantine_plan(
                plan_doc,
                findings,
                alert_meta=alert_meta,
                additional_alerts_meta=additional_alerts_meta,
                firing_alerts_count=firing_alerts_count,
                secondary_alertnames=secondary_alertnames,
            )

    if metadata_doc is not None and plan_doc is not None:
        metadata_mode = metadata_doc.get("mode")
        plan_mode = plan_doc.get("mode")
        if (
            not isinstance(metadata_mode, str)
            or not isinstance(plan_mode, str)
            or metadata_mode != plan_mode
        ):
            findings.append(
                VerificationFinding(
                    code=FORENSIC_MODE_MISMATCH_CODE,
                    path="quarantine-plan.json",
                    message=(
                        f"Campo 'mode' em quarantine-plan.json ({plan_mode!r}) diverge de "
                        f"incident-metadata.json ({metadata_mode!r})."
                    ),
                )
            )

    snapshot_path = _resolve_bundle_member_path(bundle_dir, "process-socket-snapshot.json")
    if snapshot_path is not None and snapshot_path.is_file():
        snapshot_doc = _read_forensic_json_object(
            snapshot_path, "process-socket-snapshot.json", findings
        )
        if snapshot_doc is not None:
            _verify_process_socket_snapshot(
                snapshot_doc,
                findings,
                alert_meta=alert_meta,
            )

    timeline_doc: dict[str, Any] | None = None
    timeline_path = _resolve_bundle_member_path(bundle_dir, "timeline.json")
    if timeline_path is not None and timeline_path.is_file():
        timeline_doc = _read_forensic_json_object(timeline_path, "timeline.json", findings)
        if timeline_doc is not None:
            _check_closed_keys(timeline_doc, TIMELINE_ALLOWED_KEYS, "timeline.json", findings)
            _verify_timeline(
                timeline_doc,
                findings,
                max_mttr_seconds=max_mttr_seconds,
                alert_meta=alert_meta,
                additional_alerts_meta=additional_alerts_meta,
            )

    notif_path = _resolve_bundle_member_path(bundle_dir, SERIOUS_INCIDENT_NOTIFICATION_FILENAME)
    if notif_path is not None and notif_path.is_file():
        notif_doc = _read_forensic_json_object(
            notif_path,
            SERIOUS_INCIDENT_NOTIFICATION_FILENAME,
            findings,
        )
        if notif_doc is not None:
            verify_serious_incident_notification_packet(
                notif_doc,
                findings=findings,
                bundle_files=bundle_files,
                expected_incident_id=(
                    metadata_doc.get("incident_id")
                    if isinstance(metadata_doc, dict)
                    and isinstance(metadata_doc.get("incident_id"), str)
                    else None
                ),
                expected_detected_at_utc=(
                    timeline_doc.get("detected_at")
                    if isinstance(timeline_doc, dict)
                    and isinstance(timeline_doc.get("detected_at"), str)
                    else None
                ),
                path_label=SERIOUS_INCIDENT_NOTIFICATION_FILENAME,
            )
    elif require_serious_incident_notification:
        findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_NOTIFICATION_MISSING_CODE,
                path=SERIOUS_INCIDENT_NOTIFICATION_FILENAME,
                message=(
                    "Verificação PB-IR-08 exige pacote obrigatório "
                    f"'{SERIOUS_INCIDENT_NOTIFICATION_FILENAME}' no bundle forense."
                ),
            )
        )

    return VerificationResult(
        ok=len(findings) == 0,
        bundle_dir=str(bundle_dir),
        verified_files=verified_count,
        findings=tuple(findings),
    )


def _validate_k8s_name(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned or not _K8S_DNS1123_RE.match(cleaned):
        raise ValueError(
            f"Campo '{field_name}' inválido para identificador Kubernetes DNS-1123: {value!r}."
        )
    return cleaned


def _validate_k8s_node_name(value: str, field_name: str = "k8s_node_name") -> str:
    """Valida fail-closed um nome de nó Kubernetes conforme RFC 1123 estrito (subdomínio DNS)."""
    cleaned = value.strip()
    if (
        not cleaned
        or len(cleaned) > 253
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
        or not _K8S_NODE_RFC1123_RE.fullmatch(cleaned)
    ):
        raise ValueError(
            f"{HOST_NODE_NAME_INVALID}: Campo '{field_name}' fora do padrão RFC 1123 estrito: "
            f"{value!r}."
        )
    return cleaned


def _validate_instance_target(value: str) -> str:
    """Valida fail-closed um alvo Prometheus ``instance`` no formato ``host:port``."""
    cleaned = value.strip()
    if (
        not cleaned
        or "://" in cleaned
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
        or "/" in cleaned
        or "\\" in cleaned
    ):
        raise ValueError(f"Campo 'instance' inválido para alvo de runtime/scrape: {value!r}.")

    if cleaned.startswith("["):
        close_idx = cleaned.find("]")
        if close_idx == -1 or close_idx + 2 > len(cleaned) or cleaned[close_idx + 1] != ":":
            raise ValueError(f"Campo 'instance' IPv6 inválido (esperado [host]:port): {value!r}.")
        host = cleaned[1:close_idx]
        port_raw = cleaned[close_idx + 2 :]
        try:
            ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError(f"Endereço IPv6 inválido em 'instance': {value!r}.") from exc
    else:
        if cleaned.count(":") != 1:
            raise ValueError(f"Campo 'instance' deve estar no formato host:port: {value!r}.")
        host, port_raw = cleaned.split(":", 1)
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not _INSTANCE_HOSTNAME_RE.match(host):
                raise ValueError(f"Host inválido em 'instance': {value!r}.") from None

    if not port_raw.isdigit():
        raise ValueError(f"Porta inválida em 'instance': {value!r}.")
    port = int(port_raw)
    if not (1 <= port <= 65535):
        raise ValueError(f"Porta fora da faixa 1..65535 em 'instance': {value!r}.")
    return cleaned


def _validate_tenant_id(value: str) -> str:
    """Valida fail-closed um identificador ``tenant_id`` contra injeção de caracteres."""
    cleaned = value.strip()
    if (
        not cleaned
        or ".." in cleaned
        or any(ch.isspace() or ord(ch) < 32 for ch in cleaned)
        or not _TENANT_ID_RE.match(cleaned)
    ):
        raise ValueError(
            f"Campo 'tenant_id' inválido ou rejeitado contra injeção de caracteres: {value!r}."
        )
    return cleaned


def _alert_priority_key(alert: AlertContext) -> tuple[int, int, str, tuple[str, str, str], str]:
    """Chave determinística de priorização: L5 obrigatório > severidade > startsAt > alvo > nome."""
    l5_rank = 0 if _requires_l5_containment(alert) else 1
    sev_rank = _SEV_LEVEL_RANK.get(alert.severity_level, 1)
    return (l5_rank, sev_rank, alert.starts_at, _alert_target_key(alert), alert.alertname)


def _validate_tripwire(value: Any) -> str:
    """Valida fail-closed o label ``tripwire`` (``TW1``–``TW5`` quando presente)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(
            f"{INVALID_TRIPWIRE_CODE}: Campo 'tripwire' inválido (esperado um de "
            f"{sorted(VALID_TRIPWIRE_IDS)}; obtido: {value!r})."
        )
    if value == "":
        return ""
    cleaned = value.strip().upper()
    if cleaned not in VALID_TRIPWIRE_IDS:
        raise ValueError(
            f"{INVALID_TRIPWIRE_CODE}: Campo 'tripwire' fora do conjunto permitido "
            f"{sorted(VALID_TRIPWIRE_IDS)}: {value!r}."
        )
    return cleaned


def _parse_single_alert(
    labels: dict[str, Any],
    annotations: dict[str, Any],
    starts_at_raw: Any,
    *,
    payload: dict[str, Any],
    mode: str,
) -> AlertContext:
    alertname = str(labels.get("alertname", "")).strip()
    severity = str(labels.get("severity", "")).strip().lower()
    category = str(labels.get("category", "")).strip()
    if not alertname or not severity or not category:
        raise ValueError(
            "Payload de alerta deve conter 'alertname', 'severity' e 'category' não vazios."
        )

    tripwire = _validate_tripwire(labels.get("tripwire"))
    starts_at_dt = parse_utc_timestamp(str(starts_at_raw or ""))
    sev_level = _resolve_effective_severity_level(
        alertname=alertname,
        severity=severity,
        category=category,
        tripwire=tripwire,
    )

    raw_ns = str(labels.get("k8s_ns_name", "")).strip()
    raw_pod = str(labels.get("k8s_pod_name", "")).strip()
    raw_node = str(labels.get("k8s_node_name") or labels.get("node") or "").strip()
    raw_instance = str(labels.get("instance", "")).strip()
    raw_tenant_id = str(labels.get("tenant_id", "")).strip()
    k8s_node = _validate_k8s_node_name(raw_node) if raw_node else ""

    if raw_ns or raw_pod:
        k8s_ns = _validate_k8s_name(raw_ns, "k8s_ns_name")
        k8s_pod = _validate_k8s_name(raw_pod, "k8s_pod_name")
        instance = _validate_instance_target(raw_instance) if raw_instance else ""
        tenant_id = _validate_tenant_id(raw_tenant_id) if raw_tenant_id else ""
        target_scope = AlertTargetScope.KUBERNETES_POD
    elif k8s_node:
        instance = _validate_instance_target(raw_instance) if raw_instance else ""
        tenant_id = _validate_tenant_id(raw_tenant_id) if raw_tenant_id else ""
        k8s_ns = "host-endpoint"
        k8s_pod = "arkhe-host-endpoint"
        target_scope = AlertTargetScope.HOST_ENDPOINT
    elif mode == "kubernetes":
        k8s_ns = _validate_k8s_name(raw_ns, "k8s_ns_name")
        k8s_pod = _validate_k8s_name(raw_pod, "k8s_pod_name")
        instance = ""
        tenant_id = ""
        target_scope = AlertTargetScope.KUBERNETES_POD
    elif raw_instance:
        instance = _validate_instance_target(raw_instance)
        tenant_id = _validate_tenant_id(raw_tenant_id) if raw_tenant_id else ""
        k8s_ns = "local-runtime"
        k8s_pod = "arkhe-runtime-local"
        target_scope = AlertTargetScope.RUNTIME_INSTANCE
    elif raw_tenant_id:
        tenant_id = _validate_tenant_id(raw_tenant_id)
        instance = ""
        k8s_ns = "tenant-scope"
        k8s_pod = "arkhe-tenant-scope"
        target_scope = AlertTargetScope.TENANT
    elif mode == "runtime":
        instance = ""
        tenant_id = ""
        k8s_ns = "local-runtime"
        k8s_pod = "arkhe-runtime-local"
        target_scope = AlertTargetScope.RUNTIME_INSTANCE
    else:
        raise ValueError(
            "Payload de alerta deve informar ('k8s_ns_name' e 'k8s_pod_name'), 'k8s_node_name', "
            "'instance' ou 'tenant_id' válido."
        )

    summary = redact_secrets(str(annotations.get("summary", payload.get("summary", ""))).strip())
    description = redact_secrets(
        str(annotations.get("description", payload.get("description", ""))).strip()
    )
    decision = redact_secrets(str(labels.get("decision", "")).strip())

    return AlertContext(
        alertname=alertname,
        severity=severity,
        severity_level=sev_level,
        category=category,
        k8s_ns_name=k8s_ns,
        k8s_pod_name=k8s_pod,
        starts_at=format_utc_timestamp(starts_at_dt),
        summary=summary,
        description=description,
        target_scope=target_scope,
        instance=instance,
        decision=decision,
        tenant_id=tenant_id,
        tripwire=tripwire,
        k8s_node_name=k8s_node,
    )


def parse_alert_batch(payload: dict[str, Any], *, mode: str = "dry-run") -> list[AlertContext]:
    """Normaliza lote Alertmanager (webhook ou plano) em alvos ``firing`` distintos (fail-closed)."""
    if not isinstance(payload, dict):
        raise ValueError("Payload de alerta deve ser um objeto JSON.")

    if "alerts" in payload:
        alerts_raw = payload.get("alerts")
        if not isinstance(alerts_raw, list) or not alerts_raw:
            raise ValueError(
                "Webhook Alertmanager deve conter ao menos um alerta válido em 'alerts'."
            )
        default_status = str(payload.get("status") or "firing").strip().lower() or "firing"
        firing_by_target: dict[tuple[str, str, str], AlertContext] = {}
        total_firing_count = 0
        resolved_count = 0
        for idx, item in enumerate(alerts_raw):
            if not isinstance(item, dict):
                raise ValueError(
                    f"Item alerts[{idx}] do webhook Alertmanager deve ser um objeto JSON."
                )
            raw_item_status = item.get("status")
            item_status = (
                str(raw_item_status).strip().lower()
                if raw_item_status is not None and str(raw_item_status).strip()
                else default_status
            )
            if item_status == "resolved":
                resolved_count += 1
                continue
            if item_status != "firing":
                raise ValueError(
                    f"Status inválido em alerts[{idx}]: {item_status!r} "
                    "(esperado 'firing' ou 'resolved')."
                )
            labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
            annotations = (
                item.get("annotations") if isinstance(item.get("annotations"), dict) else {}
            )
            starts_at_raw = item.get("startsAt") or payload.get("startsAt")
            parsed = _parse_single_alert(
                labels,
                annotations,
                starts_at_raw,
                payload=payload,
                mode=mode,
            )
            total_firing_count += 1
            target_key = _alert_target_key(parsed)
            existing = firing_by_target.get(target_key)
            if existing is None or _alert_priority_key(parsed) < _alert_priority_key(existing):
                firing_by_target[target_key] = parsed

        if not firing_by_target:
            raise ValueError(
                f"{NO_FIRING_ALERTS_CODE}: Webhook Alertmanager contém apenas alertas "
                f"'resolved' ({resolved_count} ignorado(s); nenhum alerta 'firing' ativo para contenção)."
            )
        ordered = sorted(firing_by_target.values(), key=_alert_priority_key)
        secondary_names = tuple(item.alertname for item in ordered[1:] if item.alertname)
        ordered[0] = dataclasses.replace(
            ordered[0],
            firing_alerts_count=total_firing_count,
            resolved_alerts_ignored=resolved_count,
            suppressed_alerts_count=max(0, total_firing_count - 1),
            secondary_alertnames=secondary_names,
        )
        return ordered

    flat_status = str(payload.get("status", "firing")).strip().lower()
    if flat_status == "resolved":
        raise ValueError(
            f"{NO_FIRING_ALERTS_ERROR_CODE}: Payload plano com status 'resolved' "
            "não pode acionar contenção."
        )
    if flat_status != "firing":
        raise ValueError(
            f"Status de alerta inválido: {flat_status!r} (esperado 'firing' ou 'resolved')."
        )
    annotations = payload.get("annotations") if isinstance(payload.get("annotations"), dict) else {}
    return [
        _parse_single_alert(
            payload,
            annotations,
            payload.get("startsAt"),
            payload=payload,
            mode=mode,
        )
    ]


def parse_alert_payload(payload: dict[str, Any], *, mode: str = "dry-run") -> AlertContext:
    """Compatibilidade retroativa: retorna o alvo primário de ``parse_alert_batch``."""
    return parse_alert_batch(payload, mode=mode)[0]


def build_quarantine_network_policy(alert: AlertContext) -> dict[str, Any]:
    """Gera manifesto NetworkPolicy de isolamento total (ingress: [], egress: [])."""
    policy_name = f"quarantine-{alert.k8s_pod_name}"[:63].rstrip("-")
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": policy_name,
            "namespace": alert.k8s_ns_name,
            "labels": {
                QUARANTINE_LABEL_KEY: QUARANTINE_LABEL_VALUE,
                "arkhe.io/managed-by": "ir-quarantine-forensics",
            },
            "annotations": {
                "arkhe.io/incident-alert": alert.alertname,
                "arkhe.io/target-pod": alert.k8s_pod_name,
                "arkhe.io/preserve-evidence": "true",
            },
        },
        "spec": {
            "podSelector": {
                "matchLabels": {
                    QUARANTINE_LABEL_KEY: QUARANTINE_LABEL_VALUE,
                }
            },
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        },
    }


def _infer_quarantined_app_name(alert: AlertContext) -> str:
    """Infere o nome do serviço/aplicação a preservar em ``arkhe.io/quarantined-app``."""
    pod_name = alert.k8s_pod_name
    # Remove sufixo padrão de Deployment (<app>-<rs-hash>-<pod-suffix>) ou StatefulSet (<app>-<ordinal>)
    candidate = re.sub(r"-[a-f0-9]{7,10}-[a-z0-9]{5}$", "", pod_name)
    if candidate == pod_name:
        candidate = re.sub(r"-\d+$", "", pod_name)
    if candidate and _K8S_DNS1123_RE.match(candidate):
        return candidate
    return pod_name


def _requires_host_isolation(alert: AlertContext) -> bool:
    """Indica se o alerta exige isolamento de host (cordon + taint + CCNP Cilium)."""
    return bool(alert.k8s_node_name) and (
        alert.target_scope == AlertTargetScope.HOST_ENDPOINT
        or alert.alertname in HOST_ISOLATION_ALERTNAMES
        or alert.category in HOST_ISOLATION_CATEGORIES
    )


def build_host_quarantine_cilium_policy(alert: AlertContext) -> dict[str, Any]:
    """Gera CiliumClusterwideNetworkPolicy fail-closed para quarentena de host."""
    node = _validate_k8s_node_name(alert.node, "node")
    sanitized_node = re.sub(r"[^a-z0-9-]", "-", node.lower())
    policy_name = f"host-quarantine-{sanitized_node}"[:63].rstrip("-")
    return {
        "apiVersion": "cilium.io/v2",
        "kind": "CiliumClusterwideNetworkPolicy",
        "metadata": {
            "name": policy_name,
            "labels": {
                QUARANTINE_LABEL_KEY: QUARANTINE_LABEL_VALUE,
                HOST_QUARANTINE_LABEL_KEY: HOST_QUARANTINE_LABEL_VALUE,
                "arkhe.io/managed-by": "ir-quarantine-forensics",
                "security.arkhe.io/policy": "host-quarantine",
            },
            "annotations": {
                "arkhe.io/incident-alert": alert.alertname,
                "arkhe.io/target-node": node,
                "arkhe.io/preserve-evidence": "true",
            },
        },
        "spec": {
            "description": (
                f"Isolamento fail-closed de host via Cilium Host Firewall para nó {node} "
                "(ingress: [], egress restrito ao plano de controle e coleta forense)"
            ),
            "nodeSelector": {
                "matchLabels": {
                    "kubernetes.io/hostname": node,
                }
            },
            "ingress": [],
            "egress": [
                {
                    "toEntities": [HOST_QUARANTINE_CONTROL_PLANE_ENTITY],
                    "toPorts": [
                        {
                            "ports": [
                                {
                                    "port": HOST_QUARANTINE_CONTROL_PLANE_PORT,
                                    "protocol": "TCP",
                                }
                            ]
                        }
                    ],
                },
                {
                    "toEndpoints": [
                        {
                            "matchLabels": {
                                "io.kubernetes.pod.namespace": HOST_QUARANTINE_FORENSIC_NAMESPACE,
                                "app.kubernetes.io/part-of": HOST_QUARANTINE_FORENSIC_PART_OF,
                            }
                        }
                    ],
                    "toPorts": [
                        {
                            "ports": [
                                {"port": port, "protocol": "TCP"}
                                for port in HOST_QUARANTINE_FORENSIC_PORTS
                            ]
                        }
                    ],
                },
            ],
        },
    }


def build_host_isolation_plan(
    alert: AlertContext,
    host_network_policy: dict[str, Any],
    *,
    applied: bool = False,
) -> dict[str, Any]:
    """Constrói o contrato estruturado de Endpoint Isolation (cordon + taint + CCNP)."""
    node = _validate_k8s_node_name(alert.k8s_node_name, "k8s_node_name")
    taint_spec = f"{HOST_QUARANTINE_TAINT_KEY}={HOST_QUARANTINE_TAINT_VALUE}"
    cordon_command = ["kubectl", "cordon", node]
    taint_command = [
        "kubectl",
        "taint",
        "nodes",
        node,
        taint_spec,
        "--overwrite",
    ]
    return {
        "node_name": node,
        "cordon_command": cordon_command,
        "taint_command": taint_command,
        "taint": taint_spec,
        "preserve_forensics_before_drain": True,
        "applied": applied,
        "required": True,
        "node": node,
        "cordon": True,
        "host_firewall_policy_name": host_network_policy["metadata"]["name"],
        "preserve_control_plane": True,
        "preserve_forensic_collection": True,
        "fail_closed": True,
        "commands": [
            cordon_command,
            taint_command,
            ["kubectl", "apply", "-f", "-"],
        ],
    }


def _execute_kubernetes_containment(
    alert: AlertContext,
    network_policy: dict[str, Any] | None,
    commands: list[list[str]],
    host_network_policy: dict[str, Any] | None = None,
) -> None:
    kubectl = shutil.which("kubectl")
    if not kubectl:
        raise RuntimeError("Binário 'kubectl' não encontrado para contenção em modo kubernetes.")

    for cmd in commands:
        exec_cmd = [kubectl, *cmd[1:]]
        stdin_payload: str | None = None
        if "-f" in cmd and "-" in cmd:
            if "-n" in cmd:
                if network_policy is None:
                    raise RuntimeError(
                        "Manifesto NetworkPolicy ausente para comando 'kubectl apply -f -'."
                    )
                stdin_payload = json.dumps(network_policy, allow_nan=False)
            else:
                if host_network_policy is None:
                    raise RuntimeError(
                        "Manifesto CiliumClusterwideNetworkPolicy ausente para comando 'kubectl apply -f -'."
                    )
                stdin_payload = json.dumps(host_network_policy, allow_nan=False)
        res = subprocess.run(
            exec_cmd,
            input=stdin_payload,
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0:
            raise RuntimeError(
                f"Falha ao executar ação de contenção via kubectl ({' '.join(cmd)}): "
                f"{res.stderr.strip()}"
            )


def _requires_l5_containment(alert: AlertContext) -> bool:
    """Indica se o alerta exige contenção obrigatória TRACE L5 e integridade V1/H5."""
    return (
        alert.category in MANDATORY_L5_CATEGORIES
        or alert.alertname in MANDATORY_L5_ALERTNAMES
        or alert.tripwire.strip().upper() in MANDATORY_L5_TRIPWIRES
    )


def _runtime_trace_level(alert: AlertContext) -> str:
    """Determina o nível TRACE (L5 para PB-IR-05/06/07 obrigatórios; L4 nos demais halts)."""
    return "L5" if _requires_l5_containment(alert) else "L4"


def _build_v1_h5_integrity_check(alert: AlertContext) -> dict[str, Any]:
    """Constrói o contrato ``v1_h5_integrity_check`` para ``runtime_halt`` e ``session-revocations.json``."""
    return {
        "required": _requires_l5_containment(alert),
        "targets": list(V1_H5_INTEGRITY_TARGETS),
        "preserve_before_termination": True,
    }


def _execute_runtime_containment(
    alert: AlertContext,
    runtime_state_dir: Path,
    contained_at_iso: str,
) -> dict[str, Any]:
    runtime_state_dir.mkdir(parents=True, exist_ok=True)
    trace_level = _runtime_trace_level(alert)
    v1_h5_integrity_check = _build_v1_h5_integrity_check(alert)

    halt_file = runtime_state_dir / "arkhe-chain.properties"
    halt_file.write_text(
        "\n".join(
            [
                "# Parada de emergência fail-closed gerada por ir_quarantine_forensics.py",
                f"# incident_alert={alert.alertname}",
                f"# trace_level={trace_level}",
                f"# audit_anchor={AUDIT_ANCHOR_FS_H5_V1}",
                f"# contained_at={contained_at_iso}",
                "emergency.halt=true",
                "",
            ]
        ),
        encoding="utf-8",
    )

    revocation_file = runtime_state_dir / "session-revocations.json"
    revocation_payload = {
        "schema_version": SCHEMA_VERSION,
        "fail_closed": True,
        "action": "revoke_all_active_sessions",
        "trace_level": trace_level,
        "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
        "v1_h5_integrity_check": v1_h5_integrity_check,
        "alertname": alert.alertname,
        "severity": alert.severity,
        "category": alert.category,
        "target_scope": alert.target_scope.value,
        "target_instance": alert.instance,
        "target_namespace": alert.k8s_ns_name,
        "target_pod": alert.k8s_pod_name,
        "revoked_at": contained_at_iso,
        "halt_file": str(halt_file),
    }
    revocation_file.write_text(
        json.dumps(revocation_payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    result: dict[str, Any] = {
        "emergency_halt": True,
        "planned_only": False,
        "trace_level": trace_level,
        "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
        "v1_h5_integrity_check": v1_h5_integrity_check,
        "halt_file": str(halt_file),
        "session_revocation_file": str(revocation_file),
        "session_revocation_action": RUNTIME_SESSION_REVOCATION_ACTION,
    }
    if alert.instance:
        result["target_instance"] = alert.instance
    return result


def _tenant_trace_level(alert: AlertContext) -> str:
    """Determina nível TRACE (L5 obrigatório, ou L3/L2) para contenção fail-closed orientada a tenant."""
    if _requires_l5_containment(alert):
        return "L5"
    return "L3" if alert.severity_level == "SEV-1" else "L2"


def _execute_tenant_containment(
    alert: AlertContext,
    runtime_state_dir: Path,
    contained_at_iso: str,
) -> dict[str, Any]:
    """Aplica contenção fail-closed TRACE L2/L3/L5 para tenant (throttling + revogação de sessões)."""
    runtime_state_dir.mkdir(parents=True, exist_ok=True)
    trace_level = _tenant_trace_level(alert)
    v1_h5_integrity_check = _build_v1_h5_integrity_check(alert)
    containment_file = runtime_state_dir / "tenant-containment.json"
    containment_payload = {
        "schema_version": SCHEMA_VERSION,
        "fail_closed": True,
        "tenant_id": alert.tenant_id,
        "trace_level": trace_level,
        "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
        "v1_h5_integrity_check": v1_h5_integrity_check,
        "alertname": alert.alertname,
        "severity": alert.severity,
        "category": alert.category,
        "target_scope": alert.target_scope.value,
        "actions": [
            "enforce_tenant_trace_throttle_l2",
            "revoke_tenant_credentials_l3",
        ],
        "contained_at": contained_at_iso,
    }
    containment_file.write_text(
        json.dumps(containment_payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )

    revocation_file = runtime_state_dir / "session-revocations.json"
    revocation_payload = {
        "schema_version": SCHEMA_VERSION,
        "fail_closed": True,
        "action": "revoke_tenant_active_sessions",
        "trace_level": trace_level,
        "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
        "v1_h5_integrity_check": v1_h5_integrity_check,
        "alertname": alert.alertname,
        "severity": alert.severity,
        "category": alert.category,
        "target_scope": alert.target_scope.value,
        "tenant_id": alert.tenant_id,
        "revoked_at": contained_at_iso,
        "containment_file": str(containment_file),
    }
    revocation_file.write_text(
        json.dumps(revocation_payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    return {
        "fail_closed": True,
        "planned_only": False,
        "tenant_id": alert.tenant_id,
        "trace_level": trace_level,
        "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
        "v1_h5_integrity_check": v1_h5_integrity_check,
        "containment_file": str(containment_file),
        "session_revocation_file": str(revocation_file),
        "actions": [
            "enforce_tenant_trace_throttle_l2",
            "revoke_tenant_credentials_l3",
        ],
    }


def run_security_recovery_drill(
    drill_script: Path = DEFAULT_RECOVERY_DRILL_SCRIPT,
) -> dict[str, Any]:
    """Executa ``scripts/security_recovery_drill.py`` em diretório temporário isolado."""
    if not drill_script.is_file():
        raise FileNotFoundError(f"Script de drill não encontrado: {drill_script}")

    with tempfile.TemporaryDirectory(prefix="arkhe-ir-recovery-drill-") as isolated_cwd:
        proc = subprocess.run(
            [sys.executable, str(drill_script)],
            cwd=isolated_cwd,
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"Falha ao executar security_recovery_drill.py (rc={proc.returncode}): "
                f"{proc.stderr.strip()}"
            )
        lines = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
        if not lines:
            raise RuntimeError("security_recovery_drill.py não produziu relatório JSON.")
        report = strict_json_load_object(lines[-1], source=drill_script.name)
        for key in ("sqliteBackupRestore", "integrityCheck", "syntheticCredentialReplacement"):
            if report.get(key) != "PASS":
                raise RuntimeError(
                    f"Ensaio security_recovery_drill.py falhou em '{key}': {report.get(key)!r}."
                )
        return sanitize_structure(report)


def _capture_redacted_logs(
    alert: AlertContext,
    *,
    mode: str,
    log_source: Path | None,
) -> str:
    if log_source is not None:
        raw_text = log_source.read_text(encoding="utf-8")
        return redact_secrets(raw_text)

    if mode == "kubernetes" and alert.target_scope == AlertTargetScope.KUBERNETES_POD:
        kubectl = shutil.which("kubectl")
        if kubectl:
            proc = subprocess.run(
                [kubectl, "logs", alert.k8s_pod_name, "-n", alert.k8s_ns_name, "--tail=500"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode == 0:
                return redact_secrets(proc.stdout)

    if alert.target_scope == AlertTargetScope.TENANT and alert.tenant_id:
        target_ref = f"tenant_id={alert.tenant_id}"
    elif alert.target_scope == AlertTargetScope.RUNTIME_INSTANCE and alert.instance:
        target_ref = f"instance={alert.instance}"
    elif alert.target_scope == AlertTargetScope.HOST_ENDPOINT and alert.k8s_node_name:
        target_ref = f"node={alert.k8s_node_name}"
    else:
        target_ref = f"{alert.k8s_ns_name}/{alert.k8s_pod_name}"
    fixture_lines = [
        f"{alert.starts_at} INFO ir-forensics target={target_ref} scope={alert.target_scope.value}",
        f"{alert.starts_at} ALERT soc alertname={alert.alertname} severity={alert.severity} category={alert.category}",
        f"{alert.starts_at} INFO containment mode={mode} preserve_evidence_before_termination=true",
        "",
    ]
    return redact_secrets("\n".join(fixture_lines))


def _capture_process_socket_snapshot(alert: AlertContext, *, mode: str) -> dict[str, Any]:
    target_doc: dict[str, Any] = {
        "scope": alert.target_scope.value,
        "namespace": alert.k8s_ns_name,
        "pod": alert.k8s_pod_name,
    }
    if alert.instance:
        target_doc["instance"] = alert.instance
    if alert.tenant_id:
        target_doc["tenant_id"] = alert.tenant_id
    if alert.k8s_node_name:
        target_doc["node_name"] = alert.k8s_node_name

    if mode == "dry-run":
        if alert.target_scope == AlertTargetScope.HOST_ENDPOINT:
            return {
                "schema_version": SCHEMA_VERSION,
                "source": "dry-run-fixture",
                "captured_at": alert.starts_at,
                "target": target_doc,
                "processes": [
                    {
                        "pid": 1,
                        "user": "root",
                        "cmdline": "/usr/bin/kubelet (simulated-tabletop)",
                    },
                    {
                        "pid": 2,
                        "user": "root",
                        "cmdline": "/usr/bin/falco (simulated-tabletop)",
                    },
                ],
                "sockets": [
                    {
                        "proto": "tcp",
                        "local": "127.0.0.1:10250",
                        "remote": "0.0.0.0:*",
                        "state": "LISTEN",
                    }
                ],
            }
        if alert.target_scope == AlertTargetScope.TENANT:
            return {
                "schema_version": SCHEMA_VERSION,
                "source": "dry-run-fixture",
                "captured_at": alert.starts_at,
                "target": target_doc,
                "processes": [
                    {
                        "pid": 1,
                        "user": "arkhe",
                        "cmdline": "/usr/local/bin/arkhe-serving-gateway (simulated-tabletop)",
                    },
                    {
                        "pid": 2,
                        "user": "arkhe",
                        "cmdline": "/usr/local/bin/arkhe-ask (simulated-tabletop)",
                    },
                ],
                "sockets": [
                    {
                        "proto": "tcp",
                        "local": "arkhe-serving-gateway:8000",
                        "remote": "0.0.0.0:*",
                        "state": "LISTEN",
                    },
                    {
                        "proto": "tcp",
                        "local": "arkhe-ask:3000",
                        "remote": "0.0.0.0:*",
                        "state": "LISTEN",
                    },
                ],
            }
        if alert.target_scope == AlertTargetScope.RUNTIME_INSTANCE:
            return {
                "schema_version": SCHEMA_VERSION,
                "source": "dry-run-fixture",
                "captured_at": alert.starts_at,
                "target": target_doc,
                "processes": [
                    {
                        "pid": 1,
                        "user": "arkhe",
                        "cmdline": "/usr/local/bin/arkhe-jules-daemon (simulated-tabletop)",
                    },
                    {
                        "pid": 2,
                        "user": "arkhe",
                        "cmdline": "/usr/local/bin/arkhe-jules-safety-sidecar (simulated-tabletop)",
                    },
                ],
                "sockets": [
                    {
                        "proto": "tcp",
                        "local": alert.instance or "127.0.0.1:9100",
                        "remote": "0.0.0.0:*",
                        "state": "LISTEN",
                    }
                ],
            }
        return {
            "schema_version": SCHEMA_VERSION,
            "source": "dry-run-fixture",
            "captured_at": alert.starts_at,
            "target": target_doc,
            "processes": [
                {"pid": 1, "user": "arkhe", "cmdline": "/usr/local/bin/arkhe-service"},
                {"pid": 42, "user": "arkhe", "cmdline": "/bin/sh -i (simulated-tabletop)"},
            ],
            "sockets": [
                {
                    "proto": "tcp",
                    "local": "10.0.0.15:8080",
                    "remote": "0.0.0.0:*",
                    "state": "LISTEN",
                }
            ],
        }

    return sanitize_structure(
        {
            "schema_version": SCHEMA_VERSION,
            "source": f"{mode}-snapshot",
            "captured_at": format_utc_timestamp(datetime.now(UTC)),
            "target": target_doc,
            "host_pid": os.getpid(),
            "processes": [{"pid": os.getpid(), "cmdline": "ir_quarantine_forensics.py"}],
            "sockets": [],
        }
    )


def _build_host_isolation_contract(node_name: str, *, applied: bool) -> dict[str, Any]:
    """Constrói contrato fail-closed ``host_isolation`` com cordon + taint (sem drenagem prévia)."""
    validated_node = _validate_k8s_node_name(node_name)
    taint_spec = f"{HOST_QUARANTINE_TAINT_KEY}={HOST_QUARANTINE_TAINT_VALUE}"
    cordon_command = ["kubectl", "cordon", validated_node]
    taint_command = [
        "kubectl",
        "taint",
        "nodes",
        validated_node,
        taint_spec,
        "--overwrite",
    ]
    return {
        "node_name": validated_node,
        "cordon_command": cordon_command,
        "taint_command": taint_command,
        "taint": taint_spec,
        "preserve_forensics_before_drain": True,
        "applied": applied,
    }


def _build_host_isolation_actions(
    host_isolation: dict[str, Any],
    host_network_policy: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Constrói itens estruturados de ``containment_actions`` para isolamento de host/nó."""
    actions: list[dict[str, Any]] = [
        {
            "action": "cordon_host_node",
            "node_name": host_isolation["node_name"],
            "node": host_isolation["node_name"],
            "command": list(host_isolation["cordon_command"]),
            "preserve_forensics_before_drain": True,
        },
        {
            "action": "taint_host_node_quarantine",
            "node_name": host_isolation["node_name"],
            "node": host_isolation["node_name"],
            "taint": host_isolation["taint"],
            "command": list(host_isolation["taint_command"]),
            "preserve_forensics_before_drain": True,
        },
    ]
    if host_network_policy is not None:
        actions.append(
            {
                "action": "apply_host_quarantine_ccnp",
                "node_name": host_isolation["node_name"],
                "node": host_isolation["node_name"],
                "policy_name": host_network_policy["metadata"]["name"],
                "command": ["kubectl", "apply", "-f", "-"],
                "preserve_forensics_before_drain": True,
            }
        )
    return actions


def _build_target_containment_plan(
    alert: AlertContext,
    *,
    mode: str,
    output_dir: Path,
    runtime_state_dir: Path | None,
    contained_iso: str,
    target_index: int,
) -> dict[str, Any]:
    """Constrói e (em modos ativos) aplica o plano de contenção fail-closed para um alvo."""
    is_runtime_instance = alert.target_scope == AlertTargetScope.RUNTIME_INSTANCE
    is_tenant_scope = alert.target_scope == AlertTargetScope.TENANT
    is_host_endpoint = alert.target_scope == AlertTargetScope.HOST_ENDPOINT
    requires_host_isolation = _requires_host_isolation(alert)
    network_policy: dict[str, Any] | None = None
    host_network_policy: dict[str, Any] | None = None
    host_isolation: dict[str, Any] | None = None
    label_patch: dict[str, Any] | None = None
    commands: list[list[str]] = []
    containment_actions: list[dict[str, Any]] = []

    if is_tenant_scope:
        trace_level = _tenant_trace_level(alert)
        containment_actions = [
            {
                "action": "enforce_tenant_trace_throttle_l2",
                "tenant_id": alert.tenant_id,
                "trace_level": "L2",
                "effective_trace_level": trace_level,
                "fail_closed": True,
            },
            {
                "action": "revoke_tenant_credentials_l3",
                "tenant_id": alert.tenant_id,
                "trace_level": "L3",
                "effective_trace_level": trace_level,
                "fail_closed": True,
            },
            {
                "action": "preserve_tenant_audit_trail_v1",
                "tenant_id": alert.tenant_id,
                "audit_anchor": "FS -> H5 + V1",
            },
        ]
    elif is_runtime_instance:
        containment_actions = [
            {
                "action": "enforce_runtime_emergency_halt",
                "target_instance": alert.instance,
                "setting": "emergency.halt=true",
                "fail_closed": True,
            },
            {
                "action": "revoke_active_runtime_sessions",
                "target_instance": alert.instance,
                "fail_closed": True,
            },
            {
                "action": "preserve_loopback_telemetry_and_receipts",
                "target_instance": alert.instance,
                "cg7_loopback_only": True,
            },
        ]
    elif is_host_endpoint:
        host_network_policy = build_host_quarantine_cilium_policy(alert)
        host_isolation = build_host_isolation_plan(
            alert,
            host_network_policy,
            applied=(mode == "kubernetes"),
        )
        commands = [list(cmd) for cmd in host_isolation["commands"]]
        containment_actions = _build_host_isolation_actions(host_isolation, host_network_policy)
    else:
        network_policy = build_quarantine_network_policy(alert)
        quarantined_app = _infer_quarantined_app_name(alert)
        label_patch = {
            "metadata": {
                "name": alert.k8s_pod_name,
                "namespace": alert.k8s_ns_name,
                "labels": {
                    QUARANTINE_LABEL_KEY: QUARANTINE_LABEL_VALUE,
                    SERVICE_SELECTOR_LABEL_KEY: None,
                    QUARANTINED_APP_LABEL_KEY: quarantined_app,
                },
            }
        }
        commands = [
            [
                "kubectl",
                "apply",
                "-n",
                alert.k8s_ns_name,
                "-f",
                "-",
            ],
            [
                "kubectl",
                "label",
                "pod",
                alert.k8s_pod_name,
                "-n",
                alert.k8s_ns_name,
                f"{QUARANTINE_LABEL_KEY}={QUARANTINE_LABEL_VALUE}",
                "--overwrite",
            ],
            [
                "kubectl",
                "label",
                "pod",
                alert.k8s_pod_name,
                "-n",
                alert.k8s_ns_name,
                f"{SERVICE_SELECTOR_LABEL_KEY}-",
                f"{QUARANTINED_APP_LABEL_KEY}={quarantined_app}",
                "--overwrite",
            ],
        ]
        containment_actions = [
            {
                "action": "apply_quarantine_network_policy",
                "policy_name": network_policy["metadata"]["name"],
                "command": commands[0],
            },
            {
                "action": "label_pod_quarantine",
                "label": f"{QUARANTINE_LABEL_KEY}={QUARANTINE_LABEL_VALUE}",
                "command": commands[1],
            },
            {
                "action": "disconnect_service_endpoints",
                "removed_label": SERVICE_SELECTOR_LABEL_KEY,
                "quarantined_app_label": f"{QUARANTINED_APP_LABEL_KEY}={quarantined_app}",
                "command": commands[2],
            },
        ]

    if requires_host_isolation and host_isolation is None and mode in {"dry-run", "kubernetes"}:
        host_network_policy = build_host_quarantine_cilium_policy(alert)
        host_isolation = build_host_isolation_plan(
            alert,
            host_network_policy,
            applied=(mode == "kubernetes"),
        )
        commands.extend(list(cmd) for cmd in host_isolation["commands"])
        containment_actions.extend(
            _build_host_isolation_actions(host_isolation, host_network_policy)
        )

    applied = False
    runtime_halt: dict[str, Any] | None = None
    tenant_containment: dict[str, Any] | None = None

    if mode == "kubernetes":
        _execute_kubernetes_containment(
            alert,
            network_policy,
            commands,
            host_network_policy=host_network_policy,
        )
        applied = True
    elif mode == "runtime":
        base_state_dir = runtime_state_dir or (output_dir / "runtime-state")
        state_dir = (
            base_state_dir if target_index == 0 else base_state_dir / f"target-{target_index}"
        )
        if is_tenant_scope:
            tenant_containment = _execute_tenant_containment(alert, state_dir, contained_iso)
        else:
            runtime_halt = _execute_runtime_containment(alert, state_dir, contained_iso)
        applied = True
    elif mode == "dry-run":
        applied = False
        if is_tenant_scope:
            tenant_containment = {
                "fail_closed": True,
                "planned_only": True,
                "tenant_id": alert.tenant_id,
                "trace_level": _tenant_trace_level(alert),
                "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
                "v1_h5_integrity_check": _build_v1_h5_integrity_check(alert),
                "actions": [
                    "enforce_tenant_trace_throttle_l2",
                    "revoke_tenant_credentials_l3",
                ],
            }
        elif is_runtime_instance:
            runtime_halt = {
                "emergency_halt": True,
                "planned_only": True,
                "trace_level": _runtime_trace_level(alert),
                "audit_anchor": AUDIT_ANCHOR_FS_H5_V1,
                "v1_h5_integrity_check": _build_v1_h5_integrity_check(alert),
                "target_instance": alert.instance,
                "session_revocation_action": "revoke_all_active_sessions",
            }
    else:
        raise ValueError(f"Modo inválido: {mode!r}.")

    plan_target: dict[str, Any] = {
        "scope": alert.target_scope.value,
        "namespace": alert.k8s_ns_name,
        "pod": alert.k8s_pod_name,
    }
    if alert.k8s_node_name:
        plan_target["node_name"] = alert.k8s_node_name
    if alert.instance:
        plan_target["instance"] = alert.instance
    if alert.tenant_id:
        plan_target["tenant_id"] = alert.tenant_id
    if alert.node:
        plan_target["node"] = alert.node

    entry: dict[str, Any] = {
        "alertname": alert.alertname,
        "severity": alert.severity,
        "severity_level": alert.severity_level,
        "category": alert.category,
        "target_scope": alert.target_scope.value,
        "applied": applied,
        "target": plan_target,
        "label_patch": label_patch,
        "network_policy": network_policy,
        "host_isolation": host_isolation,
        "host_network_policy": host_network_policy,
        "commands": commands
        if (
            (not is_runtime_instance and not is_tenant_scope and mode in {"dry-run", "kubernetes"})
            or (host_isolation is not None and mode in {"dry-run", "kubernetes"})
        )
        else [],
        "containment_actions": (
            containment_actions
            if (
                is_tenant_scope
                or is_runtime_instance
                or is_host_endpoint
                or host_isolation is not None
                or mode in {"dry-run", "kubernetes"}
            )
            else []
        ),
        "runtime_halt": runtime_halt,
        "tenant_containment": tenant_containment,
    }
    if alert.tripwire:
        entry["tripwire"] = alert.tripwire
    if _requires_l5_containment(alert) or (
        not is_tenant_scope and not is_host_endpoint and mode == "runtime"
    ):
        entry["trace_level"] = _runtime_trace_level(alert)
        entry["audit_anchor"] = AUDIT_ANCHOR_FS_H5_V1
        entry["v1_h5_integrity_check"] = _build_v1_h5_integrity_check(alert)
    return entry


def _requires_serious_incident_notification(
    alerts: list[AlertContext] | tuple[AlertContext, ...],
) -> bool:
    """Determina se o lote de alertas aciona notificação obrigatória de incidente grave (PB-IR-08)."""
    return any(item.severity_level == "SEV-1" or item.requires_l5 for item in alerts)


def _requires_serious_incident_notification_meta(
    alert_meta: dict[str, Any] | None,
    additional_alerts_meta: list[dict[str, Any]] | None,
) -> bool:
    """Determina a partir de metadados do bundle se o pacote PB-IR-08 é obrigatório."""
    all_metas: list[dict[str, Any]] = []
    if isinstance(alert_meta, dict):
        all_metas.append(alert_meta)
    if isinstance(additional_alerts_meta, list):
        all_metas.extend(item for item in additional_alerts_meta if isinstance(item, dict))
    for item in all_metas:
        if item.get("severity_level") == "SEV-1" or _requires_l5_alert_meta(item):
            return True
    return False


def _derive_serious_incident_criteria(
    alerts: list[AlertContext] | tuple[AlertContext, ...],
) -> list[str]:
    """Deriva critérios objetivos de disparo PB-IR-08 a partir dos alertas ativos."""
    criteria: list[str] = []
    seen: set[str] = set()
    for item in alerts:
        if (
            item.category == "ai-exfiltration"
            or item.alertname == "ArkheSocAiEgressDlpExfiltrationDetected"
        ):
            label = (
                f"PB-IR-07/PB-IR-08: Exfiltração bloqueada ou detectada via egress DLP "
                f"({item.alertname}, severidade={item.severity_level})."
            )
        elif (
            item.category == "defense_evasion"
            or item.alertname == "ArkheSocIndicatorRemovalDetected"
        ):
            label = (
                f"PB-IR-06/PB-IR-08: Remoção ou adulteração de logs/evidências V1/H5 "
                f"({item.alertname}, severidade={item.severity_level})."
            )
        elif item.category == "l10-quarantine" or item.alertname in {
            "ArkheSocL10QuarantineActive",
            "ArkheSocSafetySidecarUnhealthy",
        }:
            label = (
                f"PB-IR-05/PB-IR-08: Contenção SEV-1 / TRACE L4-L5 ou quarentena L10 ativa "
                f"({item.alertname}, severidade={item.severity_level})."
            )
        else:
            label = (
                f"PB-IR-08: Incidente grave {item.severity_level} em categoria '{item.category}' "
                f"({item.alertname})."
            )
        if label not in seen:
            seen.add(label)
            criteria.append(label)
    return criteria


def _summarize_containment_actions(
    containment_actions: list[Any] | tuple[Any, ...],
) -> list[str]:
    """Normaliza ações de contenção em descrições determinísticas sanitizadas para PB-IR-08."""
    summarized: list[str] = []
    seen: set[str] = set()
    for item in containment_actions:
        if isinstance(item, str):
            entry = item.strip()
        elif isinstance(item, dict):
            action_name = str(item.get("action", "")).strip()
            if not action_name:
                continue
            details: list[str] = []
            for key in ("trace_level", "effective_trace_level", "audit_anchor", "policy_name"):
                val = item.get(key)
                if isinstance(val, str) and val.strip():
                    details.append(f"{key}={val.strip()}")
            entry = f"{action_name} ({', '.join(details)})" if details else action_name
        else:
            continue
        if entry and entry not in seen:
            seen.add(entry)
            summarized.append(entry)
    return summarized


def build_serious_incident_notification_packet(
    *,
    incident_id: str,
    detected_at_utc: str,
    alerts: list[AlertContext] | tuple[AlertContext, ...],
    containment_actions: list[Any] | tuple[Any, ...],
    affected_digests: list[dict[str, str]] | tuple[dict[str, str], ...],
    notification_sla_hours: int = NOTIFICATION_SLA_HOURS_MAX,
    authority_targets: list[str] | tuple[str, ...] | None = None,
    downstream_notice_targets: list[str] | tuple[str, ...] | None = None,
    triggered_criteria: list[str] | tuple[str, ...] | None = None,
) -> dict[str, Any]:
    """Constrói pacote determinístico F0.1 de notificação de incidente grave (PB-IR-08)."""
    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ValueError("incident_id obrigatório e não vazio para PB-IR-08.")
    detected_dt = parse_utc_timestamp(detected_at_utc)
    if (
        isinstance(notification_sla_hours, bool)
        or not isinstance(notification_sla_hours, int)
        or notification_sla_hours < 1
        or notification_sla_hours > NOTIFICATION_SLA_HOURS_MAX
    ):
        raise ValueError(
            f"notification_sla_hours deve ser inteiro entre 1 e {NOTIFICATION_SLA_HOURS_MAX} "
            f"(obtido: {notification_sla_hours!r})."
        )
    deadline_dt = detected_dt + timedelta(hours=notification_sla_hours)

    resolved_criteria = (
        [str(c).strip() for c in triggered_criteria if isinstance(c, str) and c.strip()]
        if triggered_criteria is not None
        else _derive_serious_incident_criteria(alerts)
    )
    if not resolved_criteria:
        raise ValueError("triggered_criteria não pode estar vazio no pacote PB-IR-08.")

    normalized_digests: list[dict[str, str]] = []
    for digest_item in affected_digests:
        if not isinstance(digest_item, dict):
            raise ValueError(
                "Cada entrada de affected_digests deve ser um objeto {artifact, sha256}."
            )
        artifact = digest_item.get("artifact")
        sha_hex = digest_item.get("sha256")
        if (
            not isinstance(artifact, str)
            or not artifact.strip()
            or not isinstance(sha_hex, str)
            or not _SHA256_HEX_RE.match(sha_hex)
            or sha_hex == "0" * 64
        ):
            raise ValueError(
                f"Entrada inválida em affected_digests para PB-IR-08: {digest_item!r}."
            )
        normalized_digests.append({"artifact": artifact.strip(), "sha256": sha_hex})
    if not normalized_digests:
        raise ValueError("affected_digests não pode estar vazio no pacote PB-IR-08.")

    resolved_actions = _summarize_containment_actions(containment_actions)
    if not resolved_actions:
        raise ValueError("containment_actions não pode estar vazio no pacote PB-IR-08.")

    resolved_authorities = (
        [str(t).strip() for t in authority_targets if isinstance(t, str) and t.strip()]
        if authority_targets is not None
        else list(DEFAULT_SERIOUS_INCIDENT_AUTHORITY_TARGETS)
    )
    if not resolved_authorities:
        raise ValueError("authority_targets não pode estar vazio no pacote PB-IR-08.")

    resolved_downstream = (
        [str(t).strip() for t in downstream_notice_targets if isinstance(t, str) and t.strip()]
        if downstream_notice_targets is not None
        else list(DEFAULT_SERIOUS_INCIDENT_DOWNSTREAM_TARGETS)
    )
    if not resolved_downstream:
        raise ValueError("downstream_notice_targets não pode estar vazio no pacote PB-IR-08.")

    raw_packet: dict[str, Any] = {
        "schema_version": SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_VERSION,
        "playbook_id": SERIOUS_INCIDENT_PLAYBOOK_ID,
        "incident_id": incident_id.strip(),
        "detected_at_utc": format_utc_timestamp(detected_dt),
        "notification_sla_hours": notification_sla_hours,
        "notification_deadline_utc": format_utc_timestamp(deadline_dt),
        "triggered_criteria": resolved_criteria,
        "affected_digests": normalized_digests,
        "containment_actions": resolved_actions,
        "authority_targets": resolved_authorities,
        "downstream_notice_targets": resolved_downstream,
        "epistemic_status": SERIOUS_INCIDENT_EPISTEMIC_STATUS,
        "legal_certification_claimed": SERIOUS_INCIDENT_LEGAL_CERTIFICATION_CLAIMED,
    }
    return _normalize_nfc(sanitize_notification_structure(raw_packet))


def verify_serious_incident_notification_packet(
    packet: dict[str, Any],
    *,
    findings: list[VerificationFinding] | None = None,
    bundle_files: dict[str, dict[str, Any]] | None = None,
    expected_incident_id: str | None = None,
    expected_detected_at_utc: str | None = None,
    path_label: str = SERIOUS_INCIDENT_NOTIFICATION_FILENAME,
) -> list[VerificationFinding]:
    """Valida em modo fail-closed o pacote PB-IR-08 (contrato F0.1, SLA <= 24h, PII/segredos e SHA-256)."""
    out_findings = findings if findings is not None else []
    if not isinstance(packet, dict):
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                path=path_label,
                message="Pacote PB-IR-08 deve ser um objeto JSON válido.",
            )
        )
        return out_findings

    _check_closed_keys(packet, SERIOUS_INCIDENT_NOTIFICATION_ALLOWED_KEYS, path_label, out_findings)

    for required_field in SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_FIELDS:
        if required_field not in packet:
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_MISSING_CODE,
                    path=f"{path_label}:{required_field}",
                    message=f"Campo obrigatório '{required_field}' ausente em {path_label}.",
                )
            )

    if packet.get("schema_version") != SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_VERSION:
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                path=f"{path_label}:schema_version",
                message=(
                    f"schema_version inválido em {path_label}: "
                    f"esperado {SERIOUS_INCIDENT_NOTIFICATION_SCHEMA_VERSION!r}, "
                    f"obtido {packet.get('schema_version')!r}."
                ),
            )
        )

    if packet.get("playbook_id") != SERIOUS_INCIDENT_PLAYBOOK_ID:
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                path=f"{path_label}:playbook_id",
                message=(
                    f"playbook_id inválido em {path_label}: "
                    f"esperado {SERIOUS_INCIDENT_PLAYBOOK_ID!r}, obtido {packet.get('playbook_id')!r}."
                ),
            )
        )

    if (
        packet.get("epistemic_status") != SERIOUS_INCIDENT_EPISTEMIC_STATUS
        or packet.get("legal_certification_claimed") is not False
    ):
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_EPISTEMIC_VIOLATION_CODE,
                path=f"{path_label}:legal_certification_claimed",
                message=(
                    "Pacote PB-IR-08 deve manter epistemic_status='TECHNICAL_EVIDENCE_ONLY' "
                    "e legal_certification_claimed=false."
                ),
            )
        )

    incident_id = packet.get("incident_id")
    if "incident_id" in packet and (not isinstance(incident_id, str) or not incident_id.strip()):
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                path=f"{path_label}:incident_id",
                message="Campo 'incident_id' deve ser uma string não vazia.",
            )
        )
    elif (
        expected_incident_id is not None
        and isinstance(incident_id, str)
        and incident_id != expected_incident_id
    ):
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                path=f"{path_label}:incident_id",
                message=(
                    f"incident_id ({incident_id!r}) diverge de incident-metadata.json "
                    f"({expected_incident_id!r})."
                ),
            )
        )

    sla_hours = packet.get("notification_sla_hours")
    sla_valid_int = (
        isinstance(sla_hours, int) and not isinstance(sla_hours, bool) and sla_hours >= 1
    )
    if "notification_sla_hours" in packet:
        if not sla_valid_int:
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                    path=f"{path_label}:notification_sla_hours",
                    message=(
                        "notification_sla_hours deve ser inteiro positivo finito "
                        f"(obtido: {sla_hours!r})."
                    ),
                )
            )
        elif sla_hours > NOTIFICATION_SLA_HOURS_MAX:
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_SLA_EXCEEDED_CODE,
                    path=f"{path_label}:notification_sla_hours",
                    message=(
                        f"notification_sla_hours ({sla_hours}h) excede o teto máximo de "
                        f"{NOTIFICATION_SLA_HOURS_MAX}h (PB-IR-08 / EU AI Act Art. 55(1)(c))."
                    ),
                )
            )

    detected_dt: datetime | None = None
    if "detected_at_utc" in packet:
        try:
            detected_dt = parse_utc_timestamp(packet["detected_at_utc"])
        except (TypeError, ValueError) as exc:
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                    path=f"{path_label}:detected_at_utc",
                    message=f"detected_at_utc inválido: {exc}",
                )
            )
        else:
            if expected_detected_at_utc is not None:
                try:
                    expected_dt = parse_utc_timestamp(expected_detected_at_utc)
                except (TypeError, ValueError):
                    expected_dt = None
                if expected_dt is not None and detected_dt != expected_dt:
                    out_findings.append(
                        VerificationFinding(
                            code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                            path=f"{path_label}:detected_at_utc",
                            message=(
                                f"detected_at_utc ({packet['detected_at_utc']!r}) diverge de "
                                f"timeline.json ({expected_detected_at_utc!r})."
                            ),
                        )
                    )

    deadline_dt: datetime | None = None
    if "notification_deadline_utc" in packet:
        try:
            deadline_dt = parse_utc_timestamp(packet["notification_deadline_utc"])
        except (TypeError, ValueError) as exc:
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                    path=f"{path_label}:notification_deadline_utc",
                    message=f"notification_deadline_utc inválido: {exc}",
                )
            )

    if detected_dt is not None and deadline_dt is not None:
        window = deadline_dt - detected_dt
        effective_sla_cap = (
            min(sla_hours, NOTIFICATION_SLA_HOURS_MAX)
            if sla_valid_int
            else NOTIFICATION_SLA_HOURS_MAX
        )
        if window <= timedelta(0):
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                    path=f"{path_label}:notification_deadline_utc",
                    message="notification_deadline_utc deve ser estritamente posterior a detected_at_utc.",
                )
            )
        elif window > timedelta(hours=effective_sla_cap):
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_SLA_EXCEEDED_CODE,
                    path=f"{path_label}:notification_deadline_utc",
                    message=(
                        f"Janela de notificação ({window.total_seconds() / 3600:.2f}h) excede o "
                        f"teto SLA de {effective_sla_cap}h."
                    ),
                )
            )

    for list_field in (
        "triggered_criteria",
        "containment_actions",
        "authority_targets",
        "downstream_notice_targets",
    ):
        if list_field not in packet:
            continue
        raw_items = packet.get(list_field)
        if (
            not isinstance(raw_items, list)
            or not raw_items
            or not all(isinstance(x, str) and bool(x.strip()) for x in raw_items)
        ):
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                    path=f"{path_label}:{list_field}",
                    message=f"Campo '{list_field}' deve ser uma lista não vazia de strings não vazias.",
                )
            )

    if "affected_digests" in packet:
        raw_digests = packet.get("affected_digests")
        digest_by_artifact: dict[str, str] = {}
        if not isinstance(raw_digests, list) or not raw_digests:
            out_findings.append(
                VerificationFinding(
                    code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                    path=f"{path_label}:affected_digests",
                    message="Campo 'affected_digests' deve ser uma lista não vazia de objetos {artifact, sha256}.",
                )
            )
        else:
            for idx, entry in enumerate(raw_digests):
                entry_path = f"{path_label}:affected_digests[{idx}]"
                if not isinstance(entry, dict):
                    out_findings.append(
                        VerificationFinding(
                            code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                            path=entry_path,
                            message="Entrada de affected_digests deve ser um objeto JSON.",
                        )
                    )
                    continue
                _check_closed_keys(
                    entry,
                    SERIOUS_INCIDENT_AFFECTED_DIGEST_ALLOWED_KEYS,
                    entry_path,
                    out_findings,
                )
                art = entry.get("artifact")
                sha = entry.get("sha256")
                if (
                    not isinstance(art, str)
                    or not art.strip()
                    or not isinstance(sha, str)
                    or not _SHA256_HEX_RE.match(sha)
                    or sha == "0" * 64
                ):
                    out_findings.append(
                        VerificationFinding(
                            code=SERIOUS_INCIDENT_FIELD_INVALID_CODE,
                            path=entry_path,
                            message=f"Entrada de digest inválida em affected_digests: {entry!r}.",
                        )
                    )
                    continue
                digest_by_artifact[art.strip()] = sha

        if isinstance(bundle_files, dict) and digest_by_artifact:
            for art, sha in digest_by_artifact.items():
                if art in bundle_files and isinstance(bundle_files[art], dict):
                    manifest_sha = bundle_files[art].get("sha256")
                    if manifest_sha != sha:
                        out_findings.append(
                            VerificationFinding(
                                code=SERIOUS_INCIDENT_DIGEST_MISMATCH_CODE,
                                path=f"{path_label}:affected_digests[{art}]",
                                message=(
                                    f"Digest SHA-256 de '{art}' em {path_label} ({sha}) diverge "
                                    f"de SHA256SUMS.json ({manifest_sha})."
                                ),
                            )
                        )
            for req_file in REQUIRED_BUNDLE_FILES:
                if req_file in bundle_files and isinstance(bundle_files[req_file], dict):
                    expected_sha = bundle_files[req_file].get("sha256")
                    if (
                        req_file not in digest_by_artifact
                        or digest_by_artifact[req_file] != expected_sha
                    ):
                        out_findings.append(
                            VerificationFinding(
                                code=SERIOUS_INCIDENT_DIGEST_MISMATCH_CODE,
                                path=f"{path_label}:affected_digests[{req_file}]",
                                message=(
                                    f"Artefato obrigatório '{req_file}' ausente ou divergente em "
                                    f"affected_digests frente a SHA256SUMS.json."
                                ),
                            )
                        )

    try:
        serialized_packet = _canonical_json_bytes(packet).decode("utf-8")
    except (TypeError, ValueError, StrictParseError):
        serialized_packet = json.dumps(
            packet,
            ensure_ascii=False,
            allow_nan=False,
            default=str,
        )

    leaked_secrets = find_leaked_secrets(serialized_packet)
    if leaked_secrets:
        out_findings.append(
            VerificationFinding(
                code="SECRET_LEAK_DETECTED",
                path=path_label,
                message=(
                    f"Segredo literal detectado no pacote PB-IR-08 ({path_label}): "
                    f"{', '.join(leaked_secrets)}."
                ),
            )
        )

    leaked_pii = find_leaked_pii(serialized_packet)
    if leaked_pii:
        out_findings.append(
            VerificationFinding(
                code=SERIOUS_INCIDENT_PII_LEAK_DETECTED_CODE,
                path=path_label,
                message=(
                    f"Vazamento de PII detectado no pacote PB-IR-08 ({path_label}): "
                    f"{', '.join(leaked_pii)}."
                ),
            )
        )

    return out_findings


def execute_incident_response(
    alert_payload: dict[str, Any],
    *,
    mode: str,
    output_dir: Path,
    runtime_state_dir: Path | None = None,
    log_source: Path | None = None,
    detected_at: str | None = None,
    contained_at: str | None = None,
    max_mttr_seconds: float | None = None,
    run_recovery_drill: bool = False,
    drill_script: Path = DEFAULT_RECOVERY_DRILL_SCRIPT,
    emit_serious_incident_notification: bool = False,
    notification_sla_hours: int = NOTIFICATION_SLA_HOURS_MAX,
) -> tuple[dict[str, Any], VerificationResult]:
    """Executa Fase 1 (contenção fail-closed) + Fase 2 (coleta forense + SHA-256)."""
    if max_mttr_seconds is not None and (
        isinstance(max_mttr_seconds, bool)
        or not isinstance(max_mttr_seconds, (int, float))
        or not math.isfinite(max_mttr_seconds)
        or max_mttr_seconds < 0
    ):
        raise ValueError(
            "Parâmetro 'max_mttr_seconds' deve ser número finito não negativo "
            f"(obtido: {max_mttr_seconds!r})."
        )
    alerts_batch = parse_alert_batch(alert_payload, mode=mode)
    alert = alerts_batch[0]
    secondary_alerts = alerts_batch[1:]

    alerted_dt = min(parse_utc_timestamp(item.starts_at) for item in alerts_batch)
    detected_dt = parse_utc_timestamp(detected_at) if detected_at else alerted_dt
    if detected_dt > alerted_dt:
        raise ValueError("detected_at não pode ser posterior a alerted_at (startsAt).")

    output_dir.mkdir(parents=True, exist_ok=True)
    if contained_at is not None:
        contained_dt = parse_utc_timestamp(contained_at)
    else:
        now_dt = datetime.now(UTC)
        contained_dt = now_dt if now_dt >= alerted_dt else alerted_dt + timedelta(seconds=1)
    contained_iso = format_utc_timestamp(contained_dt)

    primary_entry = _build_target_containment_plan(
        alert,
        mode=mode,
        output_dir=output_dir,
        runtime_state_dir=runtime_state_dir,
        contained_iso=contained_iso,
        target_index=0,
    )
    additional_entries = [
        _build_target_containment_plan(
            sec_alert,
            mode=mode,
            output_dir=output_dir,
            runtime_state_dir=runtime_state_dir,
            contained_iso=contained_iso,
            target_index=idx,
        )
        for idx, sec_alert in enumerate(secondary_alerts, start=1)
    ]

    drill_report: dict[str, Any] | None = None
    if run_recovery_drill:
        drill_report = run_security_recovery_drill(drill_script=drill_script)

    playbook_default_ceiling = min(
        PLAYBOOK_CONTAINMENT_CEILING_SECONDS.get(item.severity_level, 300.0)
        for item in alerts_batch
    )
    playbook_ceiling = (
        min(max_mttr_seconds, playbook_default_ceiling)
        if max_mttr_seconds is not None
        else playbook_default_ceiling
    )
    mttd_seconds = round((alerted_dt - detected_dt).total_seconds(), 3)
    mttr_seconds = round((contained_dt - alerted_dt).total_seconds(), 3)
    timeline = TimelineMetrics(
        detected_at=format_utc_timestamp(detected_dt),
        alerted_at=format_utc_timestamp(alerted_dt),
        contained_at=contained_iso,
        mttd_seconds=mttd_seconds,
        mttr_containment_seconds=mttr_seconds,
        playbook_mttr_ceiling_seconds=playbook_ceiling,
        within_mttr_sla=mttr_seconds <= playbook_ceiling,
    )

    is_runtime_instance = alert.target_scope == AlertTargetScope.RUNTIME_INSTANCE
    is_tenant_scope = alert.target_scope == AlertTargetScope.TENANT
    is_host_endpoint = alert.target_scope == AlertTargetScope.HOST_ENDPOINT
    if is_tenant_scope:
        incident_key = (
            f"{alert.alertname}|{alert.target_scope.value}|{alert.tenant_id}|{alert.starts_at}"
        )
    elif is_runtime_instance:
        incident_key = (
            f"{alert.alertname}|{alert.target_scope.value}|{alert.instance}|{alert.starts_at}"
        )
    elif is_host_endpoint:
        incident_key = (
            f"{alert.alertname}|{alert.target_scope.value}|{alert.k8s_node_name}|{alert.starts_at}"
        )
    else:
        incident_key = (
            f"{alert.alertname}|{alert.k8s_ns_name}|{alert.k8s_pod_name}|{alert.starts_at}"
        )
    if secondary_alerts:
        sec_keys = ",".join(
            f"{s.alertname}|{'|'.join(_alert_target_key(s))}|{s.starts_at}"
            for s in secondary_alerts
        )
        incident_key = f"{incident_key}||{sec_keys}"
    incident_id = hashlib.sha256(incident_key.encode()).hexdigest()[:16]

    incident_metadata_raw: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "incident_id": f"ir-{incident_id}",
        "mode": mode,
        "preserve_evidence_before_termination": True,
        "alert": alert.to_dict(),
        "firing_alerts_count": alert.firing_alerts_count,
        "resolved_alerts_ignored": alert.resolved_alerts_ignored,
        "suppressed_alerts_count": alert.suppressed_alerts_count,
        "secondary_alertnames": list(alert.secondary_alertnames),
        "playbook_containment_ceiling_seconds": playbook_ceiling,
        "playbook_mttr_ceiling_seconds": playbook_ceiling,
        "recovery_drill": drill_report,
    }
    if secondary_alerts:
        incident_metadata_raw["additional_alerts"] = [item.to_dict() for item in secondary_alerts]
    incident_metadata = sanitize_structure(incident_metadata_raw)

    plan_doc_raw: dict[str, Any] = {
        "schema_version": QUARANTINE_PLAN_SCHEMA_VERSION,
        "mode": mode,
        "target_scope": primary_entry["target_scope"],
        "applied": primary_entry["applied"],
        "target": primary_entry["target"],
        "destructive_actions_prohibited": list(PROHIBITED_DESTRUCTIVE_COMMANDS),
        "label_patch": primary_entry["label_patch"],
        "network_policy": primary_entry["network_policy"],
        "host_isolation": primary_entry["host_isolation"],
        "host_network_policy": primary_entry["host_network_policy"],
        "commands": primary_entry["commands"],
        "containment_actions": primary_entry["containment_actions"],
        "runtime_halt": primary_entry["runtime_halt"],
        "tenant_containment": primary_entry["tenant_containment"],
        "additional_targets": additional_entries,
    }
    for optional_key in (
        "host_isolation",
        "tripwire",
        "trace_level",
        "audit_anchor",
        "v1_h5_integrity_check",
    ):
        if optional_key in primary_entry:
            plan_doc_raw[optional_key] = primary_entry[optional_key]

    quarantine_plan = sanitize_structure(plan_doc_raw)

    logs_redacted = _capture_redacted_logs(alert, mode=mode, log_source=log_source)
    process_snapshot = _capture_process_socket_snapshot(alert, mode=mode)

    (output_dir / "incident-metadata.json").write_text(
        json.dumps(incident_metadata, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    (output_dir / "quarantine-plan.json").write_text(
        json.dumps(quarantine_plan, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    (output_dir / "logs-redacted.log").write_text(logs_redacted, encoding="utf-8")
    (output_dir / "process-socket-snapshot.json").write_text(
        json.dumps(process_snapshot, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    (output_dir / "timeline.json").write_text(
        json.dumps(timeline.to_dict(), indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )

    if emit_serious_incident_notification:
        core_digests: list[dict[str, str]] = [
            {
                "artifact": filename,
                "sha256": compute_file_sha256(output_dir / filename),
            }
            for filename in REQUIRED_BUNDLE_FILES
        ]
        if (
            isinstance(drill_report, dict)
            and isinstance(drill_report.get("backupSha256"), str)
            and _SHA256_HEX_RE.match(drill_report["backupSha256"])
        ):
            core_digests.append(
                {
                    "artifact": "recovery_drill:backup",
                    "sha256": drill_report["backupSha256"],
                }
            )
        all_containment_actions: list[Any] = list(quarantine_plan.get("containment_actions") or [])
        runtime_halt_cfg = quarantine_plan.get("runtime_halt")
        if isinstance(runtime_halt_cfg, dict) and runtime_halt_cfg.get("emergency_halt") is True:
            all_containment_actions.append("enforce_runtime_emergency_halt (emergency.halt=true)")
            revocation_action = runtime_halt_cfg.get("session_revocation_action")
            if isinstance(revocation_action, str) and revocation_action.strip():
                all_containment_actions.append(revocation_action.strip())
        tenant_cfg = quarantine_plan.get("tenant_containment")
        if isinstance(tenant_cfg, dict) and isinstance(tenant_cfg.get("actions"), list):
            all_containment_actions.extend(tenant_cfg["actions"])
        for extra_target in quarantine_plan.get("additional_targets") or []:
            if isinstance(extra_target, dict):
                all_containment_actions.extend(extra_target.get("containment_actions") or [])
        serious_notif_packet = build_serious_incident_notification_packet(
            incident_id=incident_metadata["incident_id"],
            detected_at_utc=timeline.detected_at,
            alerts=alerts_batch,
            containment_actions=all_containment_actions,
            affected_digests=core_digests,
            notification_sla_hours=notification_sla_hours,
        )
        (output_dir / SERIOUS_INCIDENT_NOTIFICATION_FILENAME).write_text(
            json.dumps(serious_notif_packet, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
            encoding="utf-8",
        )

    sha256_manifest = build_sha256sums_manifest(output_dir, generated_at=contained_iso)
    (output_dir / SHA256SUMS_FILENAME).write_text(
        json.dumps(sha256_manifest, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8",
    )

    verification = verify_forensic_bundle(
        output_dir,
        max_mttr_seconds=max_mttr_seconds,
        require_serious_incident_notification=emit_serious_incident_notification,
    )
    summary_payload = {
        "incident_id": incident_metadata["incident_id"],
        "mode": mode,
        "output_dir": str(output_dir),
        "timeline": timeline.to_dict(),
        "verification": verification.to_dict(),
    }
    return summary_payload, verification


def build_arg_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI para execução de contenção/forense e verificação de bundle."""
    parser = argparse.ArgumentParser(
        description=(
            "CLI de contenção/quarentena fail-closed, coleta forense com cadeia de custódia "
            "SHA-256 e verificador de integridade."
        )
    )
    parser.add_argument(
        "--alert-file",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON de alerta (webhook Alertmanager ou JSON plano).",
    )
    parser.add_argument(
        "--alert-json",
        type=str,
        default=None,
        help="Payload JSON de alerta passado inline.",
    )
    parser.add_argument(
        "--mode",
        choices=("dry-run", "kubernetes", "runtime"),
        default="dry-run",
        help="Modo de contenção: dry-run (padrão), kubernetes ou runtime.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=None,
        help="Diretório de saída onde o bundle forense será empacotado.",
    )
    parser.add_argument(
        "--runtime-state-dir",
        type=Path,
        default=None,
        help="Diretório isolado para emergency.halt=true e revogação de sessão em --mode runtime.",
    )
    parser.add_argument(
        "--log-source",
        type=Path,
        default=None,
        help="Arquivo de logs opcional a ser ingerido e sanitizado no bundle forense.",
    )
    parser.add_argument(
        "--detected-at",
        type=str,
        default=None,
        help="Timestamp UTC ISO-8601 de detecção (opcional para replays determinísticos).",
    )
    parser.add_argument(
        "--contained-at",
        type=str,
        default=None,
        help="Timestamp UTC ISO-8601 de contenção (opcional para replays determinísticos).",
    )
    parser.add_argument(
        "--run-recovery-drill",
        action="store_true",
        help="Aciona o ensaio sintético scripts/security_recovery_drill.py em diretório isolado.",
    )
    parser.add_argument(
        "--emit-serious-incident-notification",
        action="store_true",
        help="Gera e integra o pacote PB-IR-08 (serious_incident_notification.json) no bundle SHA-256.",
    )
    parser.add_argument(
        "--verify-bundle",
        type=Path,
        default=None,
        help="Verifica integridade SHA-256, contrato e MTTR de um bundle forense existente.",
    )
    parser.add_argument(
        "--max-mttr-seconds",
        type=float,
        default=None,
        help="Teto máximo de MTTR de contenção (em segundos) para validação fail-closed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite saída estruturada em JSON.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.verify_bundle is not None:
        result = verify_forensic_bundle(
            args.verify_bundle,
            max_mttr_seconds=args.max_mttr_seconds,
        )
        if args.json:
            print(json.dumps(result.to_dict(), indent=2, ensure_ascii=False, allow_nan=False))
        elif result.ok:
            print(
                f"OK: Bundle forense íntegro ({result.verified_files} arquivos verificados "
                f"em {result.bundle_dir})."
            )
        else:
            print(
                f"FALHA: Verificação fail-closed encontrou {len(result.findings)} "
                f"violação(ões) em {result.bundle_dir}:",
                file=sys.stderr,
            )
            for finding in result.findings:
                print(
                    f"  - [{finding.code}] {finding.path}: {finding.message}",
                    file=sys.stderr,
                )
        return 0 if result.ok else 1

    if args.alert_file is None and args.alert_json is None:
        parser.error(
            "Informe --alert-file <caminho>, --alert-json <json> ou --verify-bundle <dir>."
        )
    if args.output_dir is None:
        parser.error("Informe --output-dir <dir> ao executar contenção e coleta forense.")

    try:
        if args.alert_file is not None:
            raw_alert = strict_json_load_object(args.alert_file)
        else:
            raw_alert = strict_json_load_object(args.alert_json, source="--alert-json")
        summary, verification = execute_incident_response(
            raw_alert,
            mode=args.mode,
            output_dir=args.output_dir,
            runtime_state_dir=args.runtime_state_dir,
            log_source=args.log_source,
            detected_at=args.detected_at,
            contained_at=args.contained_at,
            max_mttr_seconds=args.max_mttr_seconds,
            run_recovery_drill=args.run_recovery_drill,
            emit_serious_incident_notification=args.emit_serious_incident_notification,
        )
    except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
        print(f"ERRO (fail-closed): {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False, allow_nan=False))
    elif verification.ok:
        print(
            f"OK: Contenção ({args.mode}) e bundle forense gerados e verificados em "
            f"{args.output_dir} (MTTR={summary['timeline']['mttr_containment_seconds']}s)."
        )
    else:
        print(
            f"FALHA: Bundle forense gerado em {args.output_dir} falhou na validação fail-closed:",
            file=sys.stderr,
        )
        for finding in verification.findings:
            print(f"  - [{finding.code}] {finding.path}: {finding.message}", file=sys.stderr)

    return 0 if verification.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
