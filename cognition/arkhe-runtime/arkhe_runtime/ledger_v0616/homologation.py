"""Contratos e matriz verificável de homologação G0–G12 do LedgerV0616 (v0.6.17).

Aplica disciplina epistêmica estrita em toda a cadeia de avaliação:
  - ``IMPLEMENTED != STATIC_VERIFIED != TESTED_PASS != HOMOLOGATED``
  - ``READY_FOR_INTEGRATION_TESTING != INTEGRATION_TESTS_PASSED != HOMOLOGATED_WITH_SCOPE != FROZEN``
  - ``AGI = NOT_DEMONSTRATED`` (invariante imutável independente do veredito de engenharia).

Reutiliza diretamente ``NCA001LedgerAdapter`` e ``evaluate_platform_lock_matrix()``
já existentes no subpacote ``arkhe_runtime.ledger_v0616``, sem qualquer uso de
``assert`` em código de produção (compatível com ``python -O``).
"""

from __future__ import annotations

import argparse
import errno
import math
import os
import re
import stat
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Literal, Protocol, runtime_checkable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .adversarial_catalog import (
    ADVERSARIAL_CATALOG_SCHEMA,
    ADVERSARIAL_CATALOG_TOTAL_CASES,
    AdversarialCoverageReport,
)
from .contracts import (
    ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    BLOCKED_NETWORK_FILESYSTEM_PREFIXES,
    BLOCKED_NETWORK_FILESYSTEM_TYPES,
    DEFAULT_MAX_JSON_BYTES,
    G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION,
    JSON_DOS_LIMIT_EXCEEDED,
    PLATFORM_ATTESTATION_OS_NAMES,
    POLICY_VERSION,
    AdjudicationError,
    AuthorityTrustStoreProtocol,
    FsTypeDetector,
    IntegrityError,
    NCA001GateStatus,
    PrincipalSignerProtocol,
    SignedPlatformAttestation,
    V0617ManifestVerificationResult,
)
from .crypto_and_locks_v0616 import (
    AuthorityTrustStore,
    PrincipalSigner,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    is_pos_int,
    sha256_file,
    sha256_json,
    strict_json_loads,
    write_atomic_replace,
)
from .nca001_adapter import (
    NCA001AntiRollbackGateResult,
    NCA001LedgerAdapter,
    evaluate_platform_lock_matrix,
    verify_platform_attestation,
    verify_v0617_sha256_manifest,
    write_v0617_sha256_manifest,
)

# ---------------------------------------------------------------------------
# Constantes de política, escopo epistêmico e requisitos de fechamento
# ---------------------------------------------------------------------------

HOMOLOGATION_SCHEMA = "aaca-ledger-homologation-matrix-v0.6.17"
HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING = "HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING"
HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH = "HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH"
TRUST_STORE_SCHEMA = "aaca-trust-store-v0.6.16"
HOMOLOGATION_CLI_TRUST_STORE_INVALID = "HOMOLOGATION_CLI_TRUST_STORE_INVALID"
HOMOLOGATION_CLI_TRUST_STORE_SCOPE_VIOLATION = "HOMOLOGATION_CLI_TRUST_STORE_SCOPE_VIOLATION"
HOMOLOGATION_CLI_ALLOWED_G9_ROLES: frozenset[str] = frozenset({"m4_gate"})
BENCHMARK_K1_K24_SCHEMA = "aaca-benchmark-k1-k24-report-v0.6.17"
PLATFORM_NATIVE_PROBE_SCHEMA = "aaca-platform-native-probe-v0.6.17"
G12_APPROVAL_SIGN_DOMAIN = "aaca-g12-approval-v0.6.17"
AGI_STATUS_NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
NETWORK_FS_SUPPORT_STATUS = "NOT_ESTABLISHED"

HOMOLOGATION_ARTIFACT_MAX_BYTES: int = DEFAULT_MAX_JSON_BYTES
HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED: str = "SYMLINK_COMPONENT_REJECTED"
HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE: str = "HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE"
HOMOLOGATION_ARTIFACT_TOO_LARGE: str = "HOMOLOGATION_ARTIFACT_TOO_LARGE"
HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA: str = "HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA"
HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES: str = "HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES"

_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_COMMIT_SHA_RE = re.compile(r"\A[0-9a-fA-F]{7,64}\Z")

REQUIRED_G9_PLATFORMS: tuple[str, ...] = (
    "linux_ext4",
    "linux_xfs",
    "macos_apfs",
    "windows_ntfs",
)

SUPPORTED_G9_REAL_FILESYSTEMS: frozenset[str] = frozenset({"ext4", "xfs", "apfs", "ntfs"})

G9_FILESYSTEM_TO_PLATFORM_ID: dict[str, str] = {
    "ext4": "linux_ext4",
    "xfs": "linux_xfs",
    "apfs": "macos_apfs",
    "ntfs": "windows_ntfs",
}

_G9_PLATFORM_EXPECTED_OS: dict[str, Literal["posix", "nt"]] = {
    "linux_ext4": "posix",
    "linux_xfs": "posix",
    "macos_apfs": "posix",
    "windows_ntfs": "nt",
}

BLOCKED_EPHEMERAL_G9_FS_TYPES: frozenset[str] = frozenset(
    {
        "overlay",
        "overlayfs",
        "tmpfs",
        "ramfs",
    }
)

BLOCKED_EPHEMERAL_G9_FS_PREFIXES: tuple[str, ...] = ("overlay", "tmpfs", "ramfs")

BLOCKED_NETWORK_FS_PREFIXES: tuple[str, ...] = (
    *BLOCKED_NETWORK_FILESYSTEM_PREFIXES,
    "smb",
    "cifs",
)

BLOCKED_NETWORK_FS_TYPES: frozenset[str] = BLOCKED_NETWORK_FILESYSTEM_TYPES

BLOCKED_G9_FILESYSTEM_TYPES: frozenset[str] = (
    BLOCKED_NETWORK_FS_TYPES | BLOCKED_EPHEMERAL_G9_FS_TYPES
)

BLOCKED_G9_FILESYSTEM_PREFIXES: tuple[str, ...] = (
    *BLOCKED_NETWORK_FS_PREFIXES,
    *BLOCKED_EPHEMERAL_G9_FS_PREFIXES,
)

BENCHMARK_K1_K24_IDS: tuple[str, ...] = tuple(f"K{idx}" for idx in range(1, 25))
PLATFORM_J1_J12_IDS: tuple[str, ...] = tuple(f"J{idx}" for idx in range(1, 13))
BENCHMARK_K1_K24_CATEGORIES: frozenset[str] = frozenset(
    {
        "SEGMENT_ROTATION",
        "JSON_DOS_LIMITS",
        "HOMOLOGATION_SCALABILITY",
    }
)

REQUIRED_CLOSING_EVIDENCE_FIELDS: tuple[str, ...] = (
    "evidence_id",
    "gate_id",
    "artifact_sha256",
    "artifact_path",
    "commit_sha",
    "verifier_id",
    "command",
    "summary",
)

# Códigos canônicos de bloqueio para amarração uniforme ao commit alvo (expected_commit_sha):
# - ``EVIDENCE_COMMIT_SHA_MISMATCH:<evidence_id>`` para ``EvidenceRecord`` em ``G0–G12``
#   (incluindo todos os pré-requisitos ``G0–G11``).
# - ``G11_BENCHMARK_COMMIT_SHA_MISMATCH`` para ``BenchmarkK1K24Report`` em ``G11``.
# - ``G11_ADVERSARIAL_COMMIT_SHA_MISSING`` e ``G11_ADVERSARIAL_COMMIT_SHA_MISMATCH``
#   para ``AdversarialCoverageReport`` em ``G11``.
EVIDENCE_COMMIT_SHA_MISMATCH_PREFIX = "EVIDENCE_COMMIT_SHA_MISMATCH"
G11_BENCHMARK_COMMIT_SHA_MISMATCH_CODE = "G11_BENCHMARK_COMMIT_SHA_MISMATCH"
G11_ADVERSARIAL_COMMIT_SHA_MISMATCH_CODE = "G11_ADVERSARIAL_COMMIT_SHA_MISMATCH"
G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE = "G11_ADVERSARIAL_COMMIT_SHA_MISSING"

# ---------------------------------------------------------------------------
# Enums fechados (disciplina epistêmica estrita)
# ---------------------------------------------------------------------------


class ChecklistItemState(str, Enum):
    """Estados fechados e mutuamente distintos para itens de checklist e gates.

    Mantém separação estrita entre:
    ``IMPLEMENTED != STATIC_VERIFIED != TESTED_PASS != HOMOLOGATED``.
    """

    NOT_STARTED = "NOT_STARTED"
    DECLARED_ONLY = "DECLARED_ONLY"
    IMPLEMENTED = "IMPLEMENTED"
    STATIC_VERIFIED = "STATIC_VERIFIED"
    TESTED_PASS = "TESTED_PASS"
    TESTED_FAIL = "TESTED_FAIL"
    PARTIAL = "PARTIAL"
    BLOCKED = "BLOCKED"
    NOT_ESTABLISHED = "NOT_ESTABLISHED"
    HOMOLOGATED = "HOMOLOGATED"


class GateId(str, Enum):
    """Identificadores canônicos fechados dos 13 gates de homologação ``G0–G12``."""

    G0 = "G0"
    G1 = "G1"
    G2 = "G2"
    G3 = "G3"
    G4 = "G4"
    G5 = "G5"
    G6 = "G6"
    G7 = "G7"
    G8 = "G8"
    G9 = "G9"
    G10 = "G10"
    G11 = "G11"
    G12 = "G12"


class ChecklistId(str, Enum):
    """Identificadores canônicos fechados dos 13 checklists ``A–M``."""

    A = "A"
    B = "B"
    C = "C"
    D = "D"
    E = "E"
    F = "F"
    G = "G"
    H = "H"
    I = "I"  # noqa: E741
    J = "J"
    K = "K"
    L = "L"
    M = "M"


class ReleaseReadinessStatus(str, Enum):
    """Status fechados de prontidão da matriz de homologação.

    Mantém separação estrita entre:
    ``READY_FOR_INTEGRATION_TESTING != INTEGRATION_TESTS_PASSED != HOMOLOGATED_WITH_SCOPE != FROZEN``.
    """

    BLOCKED_INCOMPLETE_GATES = "BLOCKED_INCOMPLETE_GATES"
    READY_FOR_INTEGRATION_TESTING = "READY_FOR_INTEGRATION_TESTING"
    INTEGRATION_TESTS_PASSED = "INTEGRATION_TESTS_PASSED"
    HOMOLOGATED_WITH_SCOPE = "HOMOLOGATED_WITH_SCOPE"
    FROZEN = "FROZEN"


ALL_GATE_IDS: tuple[GateId, ...] = (
    GateId.G0,
    GateId.G1,
    GateId.G2,
    GateId.G3,
    GateId.G4,
    GateId.G5,
    GateId.G6,
    GateId.G7,
    GateId.G8,
    GateId.G9,
    GateId.G10,
    GateId.G11,
    GateId.G12,
)

PREREQUISITE_GATE_IDS: tuple[GateId, ...] = (
    GateId.G0,
    GateId.G1,
    GateId.G2,
    GateId.G3,
    GateId.G4,
    GateId.G5,
    GateId.G6,
    GateId.G7,
    GateId.G8,
    GateId.G9,
    GateId.G10,
    GateId.G11,
)

ALL_CHECKLIST_IDS: tuple[ChecklistId, ...] = (
    ChecklistId.A,
    ChecklistId.B,
    ChecklistId.C,
    ChecklistId.D,
    ChecklistId.E,
    ChecklistId.F,
    ChecklistId.G,
    ChecklistId.H,
    ChecklistId.I,
    ChecklistId.J,
    ChecklistId.K,
    ChecklistId.L,
    ChecklistId.M,
)

MANIFEST_ITEM_IDS: tuple[str, ...] = tuple(f"M{idx}" for idx in range(1, 25))


# ---------------------------------------------------------------------------
# Descritores de catálogos fechados (G0–G12, Checklists A–M, Manifesto M1–M24)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class GateDescriptor:
    """Metadados normativos de um gate na matriz ``G0–G12``."""

    gate_id: GateId
    checklist_id: ChecklistId
    title: str
    description: str
    manifest_ids: tuple[str, ...]


@dataclass(frozen=True)
class ChecklistDescriptor:
    """Metadados normativos de um checklist ``A–M`` vinculado a um gate."""

    checklist_id: ChecklistId
    gate_id: GateId
    title: str
    description: str


@dataclass(frozen=True)
class ManifestItemDescriptor:
    """Item verificável do manifesto ``M1–M24`` associado a um gate."""

    item_id: str
    gate_id: GateId
    title: str
    required_artifact: str


GATE_CATALOG: dict[GateId, GateDescriptor] = {
    GateId.G0: GateDescriptor(
        gate_id=GateId.G0,
        checklist_id=ChecklistId.A,
        title="Baseline de Contratos e Disciplina Epistêmica",
        description="Congelamento de contratos, schemas fechados e separação epistêmica estrita.",
        manifest_ids=("M1", "M2"),
    ),
    GateId.G1: GateDescriptor(
        gate_id=GateId.G1,
        checklist_id=ChecklistId.B,
        title="Integridade do Ledger, Ed25519 e JSON Estrito (F0.1)",
        description="Cadeia de hashes, assinaturas Ed25519 por principal e parser JSON estrito.",
        manifest_ids=("M3", "M4"),
    ),
    GateId.G2: GateDescriptor(
        gate_id=GateId.G2,
        checklist_id=ChecklistId.C,
        title="Anti-Rollback com Testemunha Monotônica Externa",
        description="Verificação anti-rollback via NCA001LedgerAdapter sob perfil controlado.",
        manifest_ids=("M5", "M6"),
    ),
    GateId.G3: GateDescriptor(
        gate_id=GateId.G3,
        checklist_id=ChecklistId.D,
        title="Matriz de Travas de Kernel POSIX/Windows e Bloqueio NFS/SMB",
        description="Execução real de travas de kernel via evaluate_platform_lock_matrix() e rejeição NFS/SMB.",
        manifest_ids=("M7", "M8"),
    ),
    GateId.G4: GateDescriptor(
        gate_id=GateId.G4,
        checklist_id=ChecklistId.E,
        title="Protocolo Transacional, Crash-Recovery e Quarentena",
        description="Invariante Recovery(f) em {CONSISTENT, FAIL_CLOSED} nas fronteiras de persistência.",
        manifest_ids=("M9", "M10"),
    ),
    GateId.G5: GateDescriptor(
        gate_id=GateId.G5,
        checklist_id=ChecklistId.F,
        title="Concorrência Multiprocesso e Ordenação de Travas",
        description="Ausência de deadlock, corrida de escrita e TOCTOU sob multiprocesso real.",
        manifest_ids=("M11", "M12"),
    ),
    GateId.G6: GateDescriptor(
        gate_id=GateId.G6,
        checklist_id=ChecklistId.G,
        title="Governança do AuthorityTrustStore, Papéis e Revogação",
        description="Separação de papéis, revogação irreversível e imutabilidade após selagem.",
        manifest_ids=("M13", "M14"),
    ),
    GateId.G7: GateDescriptor(
        gate_id=GateId.G7,
        checklist_id=ChecklistId.H,
        title="Integração Controlada NCA-001 sem Mocks",
        description="Execução ponta a ponta do ciclo NCA-001 em disco real com recibos M4.",
        manifest_ids=("M15", "M16"),
    ),
    GateId.G8: GateDescriptor(
        gate_id=GateId.G8,
        checklist_id=ChecklistId.I,
        title="Pacote Auditável Assinado e MANIFEST.sha256",
        description="Relatório assinado Ed25519/SHA-256 e verificação integral de MANIFEST.sha256.",
        manifest_ids=("M17", "M18"),
    ),
    GateId.G9: GateDescriptor(
        gate_id=GateId.G9,
        checklist_id=ChecklistId.J,
        title="Matriz de Durabilidade nas 4 Plataformas Obrigatórias",
        description="Evidência TESTED_PASS em linux_ext4, linux_xfs, macos_apfs e windows_ntfs; NFS/SMB bloqueados.",
        manifest_ids=("M19", "M20"),
    ),
    GateId.G10: GateDescriptor(
        gate_id=GateId.G10,
        checklist_id=ChecklistId.K,
        title="Fronteira de Escopo de Implantação e Testemunha Ativa",
        description="Aprovação exclusiva em NCA_001_CONTROLLED com testemunha monotônica ativa.",
        manifest_ids=("M21",),
    ),
    GateId.G11: GateDescriptor(
        gate_id=GateId.G11,
        checklist_id=ChecklistId.L,
        title="Cobertura Adversarial, Testes Negativos e Anti-DoS (K1–K24)",
        description="Validação de limites anti-DoS, entradas malformadas e invariantes fail-closed.",
        manifest_ids=("M22",),
    ),
    GateId.G12: GateDescriptor(
        gate_id=GateId.G12,
        checklist_id=ChecklistId.M,
        title="Homologação Final com Revisão Independente",
        description="Exige G0–G11 em TESTED_PASS e aprovador independente (proibida auto-aprovação).",
        manifest_ids=("M23", "M24"),
    ),
}

CHECKLIST_CATALOG: dict[ChecklistId, ChecklistDescriptor] = {
    desc.checklist_id: ChecklistDescriptor(
        checklist_id=desc.checklist_id,
        gate_id=desc.gate_id,
        title=f"Checklist {desc.checklist_id.value} — {desc.title}",
        description=desc.description,
    )
    for desc in GATE_CATALOG.values()
}

MANIFEST_CATALOG: dict[str, ManifestItemDescriptor] = {
    "M1": ManifestItemDescriptor(
        "M1", GateId.G0, "Contratos congelados do LedgerV0616", "contracts.py"
    ),
    "M2": ManifestItemDescriptor(
        "M2", GateId.G0, "Política epistêmica sem inflação de status", "homologation.py"
    ),
    "M3": ManifestItemDescriptor(
        "M3", GateId.G1, "Verificação da cadeia de eventos Ed25519", "ledger_v0616.py"
    ),
    "M4": ManifestItemDescriptor(
        "M4",
        GateId.G1,
        "Parser JSON estrito F0.1 (sem chaves duplicadas/NaN)",
        "crypto_and_locks_v0616.py",
    ),
    "M5": ManifestItemDescriptor(
        "M5", GateId.G2, "Protocolo de testemunha monotônica externa", "nca001_adapter.py"
    ),
    "M6": ManifestItemDescriptor(
        "M6",
        GateId.G2,
        "Detecção fail-closed de rollback de âncora",
        "anchor_rollback_evidence.json",
    ),
    "M7": ManifestItemDescriptor(
        "M7",
        GateId.G3,
        "Sonda de trava de kernel POSIX/Windows assinada",
        "platform_lock_attestation.json",
    ),
    "M8": ManifestItemDescriptor(
        "M8", GateId.G3, "Teste negativo fail-closed para NFS/SMB", "nfs_smb_negative_probe.json"
    ),
    "M9": ManifestItemDescriptor(
        "M9",
        GateId.G4,
        "Recuperação de crash em fronteiras de escrita",
        "crash_recovery_matrix.json",
    ),
    "M10": ManifestItemDescriptor(
        "M10",
        GateId.G4,
        "Quarentena e retomada idempotente de segmento",
        "quarantine_recovery_evidence.json",
    ),
    "M11": ManifestItemDescriptor(
        "M11",
        GateId.G5,
        "Ordenação determinística MultiKernelFileLock",
        "multilock_deadlock_probe.json",
    ),
    "M12": ManifestItemDescriptor(
        "M12", GateId.G5, "Contenção multiprocesso real sem corrupção", "mp_contention_report.json"
    ),
    "M13": ManifestItemDescriptor(
        "M13",
        GateId.G6,
        "Selagem imutável do AuthorityTrustStore",
        "trust_store_seal_evidence.json",
    ),
    "M14": ManifestItemDescriptor(
        "M14",
        GateId.G6,
        "Revogação irreversível e separação de papéis",
        "role_revocation_evidence.json",
    ),
    "M15": ManifestItemDescriptor(
        "M15", GateId.G7, "Ciclo controlado NCA-001 em disco real", "nca001_cycle_report.json"
    ),
    "M16": ManifestItemDescriptor(
        "M16", GateId.G7, "Auditoria somente-leitura e gravável pós-ciclo", "nca001_post_audit.json"
    ),
    "M17": ManifestItemDescriptor(
        "M17",
        GateId.G8,
        "Relatório de gates assinado em Ed25519",
        "nca001-gate-report-v0.6.17.json",
    ),
    "M18": ManifestItemDescriptor(
        "M18", GateId.G8, "Manifesto determinístico SHA-256 verificado", "MANIFEST.sha256"
    ),
    "M19": ManifestItemDescriptor(
        "M19",
        GateId.G9,
        "Evidência de durabilidade Linux ext4/xfs e macOS APFS",
        "g9_posix_durability.json",
    ),
    "M20": ManifestItemDescriptor(
        "M20",
        GateId.G9,
        "Evidência de durabilidade Windows NTFS e bloqueio NFS/SMB",
        "g9_windows_durability.json",
    ),
    "M21": ManifestItemDescriptor(
        "M21",
        GateId.G10,
        "Veredito de escopo controlado NCA_001_CONTROLLED",
        "g10_scope_verdict.json",
    ),
    "M22": ManifestItemDescriptor(
        "M22",
        GateId.G11,
        "Relatório da suíte adversarial e anti-DoS K1–K24",
        "g11_adversarial_report.json",
    ),
    "M23": ManifestItemDescriptor(
        "M23",
        GateId.G12,
        "Termo de aprovação independente (sem auto-aprovação)",
        "g12_independent_approval.json",
    ),
    "M24": ManifestItemDescriptor(
        "M24",
        GateId.G12,
        "Declaração de escopo e fronteira epistêmica AGI=NOT_DEMONSTRATED",
        "g12_scope_statement.json",
    ),
}


# ---------------------------------------------------------------------------
# Estruturas de entrada e relatório imutáveis (zero `assert`, compatível -O)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EvidenceRecord:
    """Registro de evidência submetido para avaliação de um gate ``G0–G12``."""

    evidence_id: str
    gate_id: GateId
    claimed_state: ChecklistItemState
    artifact_sha256: str | None = None
    artifact_path: str | None = None
    commit_sha: str | None = None
    verifier_id: str | None = None
    command: str | None = None
    summary: str = ""
    checklist_id: ChecklistId | None = None
    manifest_ids: tuple[str, ...] = ()
    platform_id: str | None = None
    declared_only: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.evidence_id, str):
            raise IntegrityError("EVIDENCE_ID_MUST_BE_STR")
        if not isinstance(self.gate_id, GateId):
            raise IntegrityError(f"INVALID_GATE_ID ({self.gate_id!r})")
        if not isinstance(self.claimed_state, ChecklistItemState):
            raise IntegrityError(f"INVALID_CHECKLIST_ITEM_STATE ({self.claimed_state!r})")
        if self.checklist_id is not None and not isinstance(self.checklist_id, ChecklistId):
            raise IntegrityError(f"INVALID_CHECKLIST_ID ({self.checklist_id!r})")
        if not isinstance(self.declared_only, bool):
            raise IntegrityError("DECLARED_ONLY_MUST_BE_BOOL")
        if not isinstance(self.manifest_ids, tuple):
            raise IntegrityError("MANIFEST_IDS_MUST_BE_TUPLE")
        for mid in self.manifest_ids:
            if mid not in MANIFEST_CATALOG:
                raise IntegrityError(f"UNKNOWN_MANIFEST_ITEM_ID ({mid!r})")


@dataclass(frozen=True)
class PlatformDurabilityEvidence:
    """Evidência por plataforma para o gate ``G9`` (4 plataformas obrigatórias; NFS/SMB bloqueados)."""

    platform_id: str
    state: ChecklistItemState
    artifact_sha256: str | None = None
    commit_sha: str | None = None
    verifier_id: str | None = None
    notes: str = ""
    signed_attestation: SignedPlatformAttestation | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.platform_id, str) or not self.platform_id.strip():
            raise IntegrityError("PLATFORM_ID_REQUIRED")
        if not isinstance(self.state, ChecklistItemState):
            raise IntegrityError(f"INVALID_PLATFORM_STATE ({self.state!r})")
        if self.signed_attestation is not None and not isinstance(
            self.signed_attestation, SignedPlatformAttestation
        ):
            raise IntegrityError(
                f"INVALID_PLATFORM_SIGNED_ATTESTATION_TYPE ({type(self.signed_attestation).__name__})"
            )


@dataclass(frozen=True)
class G12ApprovalRecord:
    """Registro de aprovação independente exigido pelo gate ``G12`` (proibida auto-aprovação)."""

    author_id: str
    executor_id: str
    approver_id: str
    scope_statement: str
    artifact_sha256: str
    commit_sha: str
    approved_for_freeze: bool = False
    approver_role: str | None = None
    approver_public_key_hex: str | None = None
    signature_hex: str | None = None
    signature_domain: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.approved_for_freeze, bool):
            raise IntegrityError("APPROVED_FOR_FREEZE_MUST_BE_BOOL")
        if self.approver_role is not None and not isinstance(self.approver_role, str):
            raise IntegrityError("APPROVER_ROLE_MUST_BE_STR_OR_NONE")
        if self.approver_public_key_hex is not None and not isinstance(
            self.approver_public_key_hex, str
        ):
            raise IntegrityError("APPROVER_PUBLIC_KEY_HEX_MUST_BE_STR_OR_NONE")
        if self.signature_hex is not None and not isinstance(self.signature_hex, str):
            raise IntegrityError("SIGNATURE_HEX_MUST_BE_STR_OR_NONE")
        if self.signature_domain is not None and not isinstance(self.signature_domain, str):
            raise IntegrityError("SIGNATURE_DOMAIN_MUST_BE_STR_OR_NONE")

    def unsigned_payload_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico determinístico assinado em Ed25519 para aprovação ``G12``."""
        return {
            "schema": HOMOLOGATION_SCHEMA,
            "policy_version": POLICY_VERSION,
            "signature_domain": G12_APPROVAL_SIGN_DOMAIN,
            "author_id": self.author_id,
            "executor_id": self.executor_id,
            "approver_id": self.approver_id,
            "approver_role": self.approver_role,
            "approver_public_key_hex": self.approver_public_key_hex,
            "scope_statement": self.scope_statement,
            "artifact_sha256": self.artifact_sha256,
            "commit_sha": self.commit_sha,
            "approved_for_freeze": self.approved_for_freeze,
        }


def sign_g12_approval(
    *,
    author_id: str,
    executor_id: str,
    scope_statement: str,
    artifact_sha256: str,
    commit_sha: str,
    signer: PrincipalSignerProtocol,
    approved_for_freeze: bool = False,
    approver_id: str | None = None,
) -> G12ApprovalRecord:
    """Assina em Ed25519 um ``G12ApprovalRecord`` no domínio fechado ``G12_APPROVAL_SIGN_DOMAIN``."""
    if not isinstance(signer, PrincipalSignerProtocol):
        raise IntegrityError(f"INVALID_G12_APPROVAL_SIGNER_TYPE ({type(signer).__name__})")
    resolved_approver_id = signer.principal_id if approver_id is None else approver_id
    if not isinstance(resolved_approver_id, str) or resolved_approver_id != signer.principal_id:
        raise IntegrityError(
            "G12_APPROVER_ID_SIGNER_MISMATCH "
            f"(approver_id={resolved_approver_id!r}, signer={signer.principal_id!r})"
        )
    pub_hex = signer.public_key_hex()
    draft = G12ApprovalRecord(
        author_id=author_id,
        executor_id=executor_id,
        approver_id=resolved_approver_id,
        scope_statement=scope_statement,
        artifact_sha256=artifact_sha256,
        commit_sha=commit_sha,
        approved_for_freeze=approved_for_freeze,
        approver_role=signer.role,
        approver_public_key_hex=pub_hex,
        signature_hex=None,
        signature_domain=G12_APPROVAL_SIGN_DOMAIN,
    )
    signature_hex = signer.sign_obj(G12_APPROVAL_SIGN_DOMAIN, draft.unsigned_payload_dict())
    return G12ApprovalRecord(
        author_id=author_id,
        executor_id=executor_id,
        approver_id=resolved_approver_id,
        scope_statement=scope_statement,
        artifact_sha256=artifact_sha256,
        commit_sha=commit_sha,
        approved_for_freeze=approved_for_freeze,
        approver_role=signer.role,
        approver_public_key_hex=pub_hex,
        signature_hex=signature_hex,
        signature_domain=G12_APPROVAL_SIGN_DOMAIN,
    )


def verify_g12_approval(
    approval: G12ApprovalRecord,
    trust_store: AuthorityTrustStoreProtocol | None,
    *,
    expected_commit_sha: str | None = None,
    expected_artifact_sha256: str | None = None,
) -> G12ApprovalRecord:
    """Verifica fail-closed a assinatura Ed25519 de ``G12ApprovalRecord`` contra ``trust_store``."""
    if not isinstance(approval, G12ApprovalRecord):
        raise IntegrityError(f"INVALID_G12_APPROVAL_TYPE ({type(approval).__name__})")
    if trust_store is None:
        raise IntegrityError("G12_APPROVAL_TRUST_STORE_REQUIRED")

    if (
        not _is_nonempty_str(approval.author_id)
        or not _is_nonempty_str(approval.executor_id)
        or not _is_nonempty_str(approval.approver_id)
        or not _is_nonempty_str(approval.scope_statement)
        or not _is_valid_hex64(approval.artifact_sha256)
        or not _is_valid_commit_sha(approval.commit_sha)
    ):
        raise IntegrityError("G12_APPROVAL_SIGNATURE_INVALID:MISSING_REQUIRED_FIELD")

    approver_norm = approval.approver_id.strip().lower()
    author_norm = approval.author_id.strip().lower()
    executor_norm = approval.executor_id.strip().lower()
    if approver_norm == author_norm or approver_norm == executor_norm:
        raise IntegrityError("G12_SELF_APPROVAL_FORBIDDEN")

    if (
        not _is_nonempty_str(approval.signature_hex)
        or not _is_nonempty_str(approval.approver_public_key_hex)
        or not _is_nonempty_str(approval.signature_domain)
    ):
        raise IntegrityError("G12_APPROVAL_SIGNATURE_REQUIRED")

    if approval.signature_domain != G12_APPROVAL_SIGN_DOMAIN:
        raise IntegrityError(
            f"G12_APPROVAL_SIGNATURE_INVALID:DOMAIN_MISMATCH ({approval.signature_domain!r})"
        )
    if not _is_nonempty_str(approval.approver_role) or approval.approver_role is None:
        raise IntegrityError("G12_APPROVAL_SIGNATURE_INVALID:MISSING_APPROVER_ROLE")
    if not _is_valid_hex64(approval.approver_public_key_hex) or (
        approval.approver_public_key_hex is None
    ):
        raise IntegrityError("G12_APPROVAL_SIGNATURE_INVALID:MALFORMED_PUBLIC_KEY_HEX")
    if not isinstance(approval.signature_hex, str) or len(approval.signature_hex) != 128:
        raise IntegrityError("G12_APPROVAL_SIGNATURE_INVALID:MALFORMED_SIGNATURE_HEX")
    try:
        sig_bytes = bytes.fromhex(approval.signature_hex)
        pub_bytes = bytes.fromhex(approval.approver_public_key_hex)
    except ValueError as exc:
        raise IntegrityError("G12_APPROVAL_SIGNATURE_INVALID:NON_HEX_ENCODING") from exc

    if expected_commit_sha is not None and approval.commit_sha != expected_commit_sha:
        raise IntegrityError(
            "G12_APPROVAL_SIGNATURE_INVALID:COMMIT_SHA_MISMATCH "
            f"(expected={expected_commit_sha!r}, got={approval.commit_sha!r})"
        )
    if (
        expected_artifact_sha256 is not None
        and approval.artifact_sha256 != expected_artifact_sha256
    ):
        raise IntegrityError(
            "G12_APPROVAL_SIGNATURE_INVALID:ARTIFACT_SHA256_MISMATCH "
            f"(expected={expected_artifact_sha256!r}, got={approval.artifact_sha256!r})"
        )

    unsigned_payload = approval.unsigned_payload_dict()
    try:
        trust_store.verify_action_signature(
            operation="APPROVE_G12_HOMOLOGATION",
            principal_id=approval.approver_id,
            claimed_role=approval.approver_role,
            domain_tag=G12_APPROVAL_SIGN_DOMAIN,
            signed_payload=unsigned_payload,
            signature_hex=approval.signature_hex,
        )
    except (AdjudicationError, IntegrityError) as exc:
        raise IntegrityError(f"G12_APPROVAL_SIGNATURE_INVALID:{exc}") from exc

    msg = G12_APPROVAL_SIGN_DOMAIN.encode("utf-8") + b"\x00" + canonical_bytes(unsigned_payload)
    try:
        pub_key = Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, msg)
    except (InvalidSignature, ValueError) as exc:
        raise IntegrityError("G12_APPROVAL_SIGNATURE_INVALID:PUBLIC_KEY_MISMATCH") from exc

    return approval


@dataclass(frozen=True)
class GateVerdict:
    """Veredito determinístico de um gate individual na matriz ``G0–G12``."""

    gate_id: GateId
    checklist_id: ChecklistId
    state: ChecklistItemState
    evidence_ids: tuple[str, ...]
    artifact_sha256s: tuple[str, ...]
    blocking_reasons: tuple[str, ...] = ()
    details: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.gate_id, GateId):
            raise IntegrityError(f"INVALID_GATE_VERDICT_ID ({self.gate_id!r})")
        if not isinstance(self.checklist_id, ChecklistId):
            raise IntegrityError(f"INVALID_GATE_VERDICT_CHECKLIST ({self.checklist_id!r})")
        if not isinstance(self.state, ChecklistItemState):
            raise IntegrityError(f"INVALID_GATE_VERDICT_STATE ({self.state!r})")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito do gate em dicionário canônico."""
        return {
            "gate_id": self.gate_id.value,
            "checklist_id": self.checklist_id.value,
            "state": self.state.value,
            "evidence_ids": list(self.evidence_ids),
            "artifact_sha256s": list(self.artifact_sha256s),
            "blocking_reasons": list(self.blocking_reasons),
            "details": self.details,
        }


@dataclass(frozen=True)
class HomologationMatrixReport:
    """Relatório agregado e imutável da matriz verificável de homologação ``G0–G12``."""

    gates: dict[GateId, GateVerdict]
    readiness_status: ReleaseReadinessStatus
    g12_homologated: bool
    frozen_allowed: bool
    g9_platform_matrix: dict[str, ChecklistItemState]
    network_fs_status: dict[str, str]
    blocking_reasons: tuple[str, ...] = ()
    anti_rollback_verdict: dict[str, Any] | None = None
    platform_lock_matrix: dict[str, str] | None = None
    adversarial_coverage: dict[str, Any] | None = None
    benchmark_k1_k24: dict[str, Any] | None = None
    manifest_verification: dict[str, Any] | None = None
    agi_status: str = AGI_STATUS_NOT_DEMONSTRATED
    schema: str = HOMOLOGATION_SCHEMA
    policy_version: str = POLICY_VERSION
    checklist_states: dict[ChecklistId, ChecklistItemState] = field(default_factory=dict)
    manifest_coverage: dict[str, ChecklistItemState] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.schema != HOMOLOGATION_SCHEMA:
            raise IntegrityError(f"INVALID_HOMOLOGATION_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_HOMOLOGATION_POLICY ({self.policy_version!r})")
        if self.agi_status != AGI_STATUS_NOT_DEMONSTRATED:
            raise IntegrityError(
                f"AGI_EPISTEMIC_BOUNDARY_VIOLATION (agi_status={self.agi_status!r})"
            )
        if not isinstance(self.gates, dict) or set(self.gates.keys()) != set(ALL_GATE_IDS):
            raise IntegrityError("HOMOLOGATION_GATES_INCOMPLETE_OR_EXTRA")
        if not isinstance(self.readiness_status, ReleaseReadinessStatus):
            raise IntegrityError(f"INVALID_READINESS_STATUS ({self.readiness_status!r})")
        if not isinstance(self.g12_homologated, bool) or not isinstance(self.frozen_allowed, bool):
            raise IntegrityError("HOMOLOGATION_FLAGS_MUST_BE_BOOL")

        prereqs_pass = all(
            self.gates[gid].state is ChecklistItemState.TESTED_PASS for gid in PREREQUISITE_GATE_IDS
        )
        if self.g12_homologated and (
            not prereqs_pass or self.gates[GateId.G12].state is not ChecklistItemState.HOMOLOGATED
        ):
            raise IntegrityError("G12_HOMOLOGATED_REQUIRES_ALL_PREREQUISITES_TESTED_PASS")
        if self.frozen_allowed and not self.g12_homologated:
            raise IntegrityError("FROZEN_REQUIRES_G12_HOMOLOGATED")
        if self.readiness_status is ReleaseReadinessStatus.FROZEN and not self.frozen_allowed:
            raise IntegrityError("FROZEN_STATUS_FORBIDDEN_WHEN_FROZEN_BLOCKED")
        if (
            self.readiness_status is ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
            and not self.g12_homologated
        ):
            raise IntegrityError("HOMOLOGATED_WITH_SCOPE_REQUIRES_G12_HOMOLOGATED")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório completo da matriz ``G0–G12`` em dicionário canônico."""
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "agi_status": self.agi_status,
            "readiness_status": self.readiness_status.value,
            "g12_homologated": self.g12_homologated,
            "frozen_allowed": self.frozen_allowed,
            "gates": {gid.value: self.gates[gid].to_dict() for gid in ALL_GATE_IDS},
            "checklist_states": {
                cid.value: self.checklist_states[cid].value
                for cid in ALL_CHECKLIST_IDS
                if cid in self.checklist_states
            },
            "manifest_coverage": {
                mid: self.manifest_coverage[mid].value
                for mid in MANIFEST_ITEM_IDS
                if mid in self.manifest_coverage
            },
            "g9_platform_matrix": {k: v.value for k, v in sorted(self.g9_platform_matrix.items())},
            "network_fs_status": dict(sorted(self.network_fs_status.items())),
            "blocking_reasons": list(self.blocking_reasons),
            "anti_rollback_verdict": self.anti_rollback_verdict,
            "platform_lock_matrix": self.platform_lock_matrix,
            "adversarial_coverage": self.adversarial_coverage,
            "benchmark_k1_k24": self.benchmark_k1_k24,
            "manifest_verification": self.manifest_verification,
        }


# ---------------------------------------------------------------------------
# Helpers internos fail-closed (O(1) por evidência, zero `assert`)
# ---------------------------------------------------------------------------

_CLOSING_STATES: frozenset[ChecklistItemState] = frozenset(
    {
        ChecklistItemState.TESTED_PASS,
        ChecklistItemState.HOMOLOGATED,
    }
)

_NON_FAILING_PRE_PASS_RANK: dict[ChecklistItemState, int] = {
    ChecklistItemState.NOT_STARTED: 0,
    ChecklistItemState.NOT_ESTABLISHED: 0,
    ChecklistItemState.DECLARED_ONLY: 1,
    ChecklistItemState.PARTIAL: 2,
    ChecklistItemState.IMPLEMENTED: 3,
    ChecklistItemState.STATIC_VERIFIED: 4,
    ChecklistItemState.TESTED_PASS: 5,
}


def _is_nonempty_str(val: object) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_valid_hex64(val: object) -> bool:
    return isinstance(val, str) and bool(_HEX64_RE.fullmatch(val))


def _is_valid_commit_sha(val: object) -> bool:
    return isinstance(val, str) and bool(_COMMIT_SHA_RE.fullmatch(val))


def _is_blocked_network_fs(platform_id: str) -> bool:
    norm = platform_id.strip().lower()
    return norm in BLOCKED_NETWORK_FS_TYPES or any(
        norm.startswith(prefix) for prefix in BLOCKED_NETWORK_FS_PREFIXES
    )


def _is_blocked_ephemeral_g9_fs(fs_name: str) -> bool:
    norm = fs_name.strip().lower()
    return norm in BLOCKED_EPHEMERAL_G9_FS_TYPES or any(
        norm.startswith(prefix) for prefix in BLOCKED_EPHEMERAL_G9_FS_PREFIXES
    )


def _is_finite_nonneg_number(val: object) -> bool:
    return (
        not isinstance(val, bool)
        and isinstance(val, (int, float))
        and math.isfinite(float(val))
        and float(val) >= 0.0
    )


def classify_g9_filesystem(fs_type: str | None) -> tuple[str | None, bool, str]:
    """Classifica um filesystem montado para elegibilidade de promoção ``G9`` (fail-closed).

    Apenas os 4 filesystems locais reais suportados (``ext4``, ``xfs``, ``apfs``, ``ntfs``)
    são elegíveis para promoção ``G9``. ``overlay``, ``tmpfs``, ``nfs``, ``smb``/``cifs``
    e qualquer filesystem desconhecido são recusados fail-closed.

    Retorna ``(target_platform_id, g9_promotable, reason_code)``.
    """
    if not isinstance(fs_type, str) or not fs_type.strip():
        return None, False, "G9_FILESYSTEM_UNDETECTED_NOT_ESTABLISHED"
    fs_norm = fs_type.strip().lower()
    if _is_blocked_network_fs(fs_norm):
        return None, False, f"G9_NETWORK_FS_BLOCKED_FAIL_CLOSED:{fs_norm}"
    if _is_blocked_ephemeral_g9_fs(fs_norm):
        return None, False, f"G9_EPHEMERAL_OR_UNION_FS_BLOCKED_FAIL_CLOSED:{fs_norm}"
    if fs_norm in G9_FILESYSTEM_TO_PLATFORM_ID:
        return G9_FILESYSTEM_TO_PLATFORM_ID[fs_norm], True, "SUPPORTED_REAL_FILESYSTEM"
    return None, False, f"G9_UNSUPPORTED_FILESYSTEM_NOT_ESTABLISHED:{fs_norm}"


def is_allowed_negative_cli_fs_override(fs_type: str | None) -> bool:
    """Retorna ``True`` apenas para filesystems bloqueados aceitos em teste negativo CLI."""
    if not isinstance(fs_type, str) or not fs_type.strip():
        return False
    fs_norm = fs_type.strip().lower()
    return _is_blocked_network_fs(fs_norm) or _is_blocked_ephemeral_g9_fs(fs_norm)


def validate_cli_fs_type_override(fs_type_override: str) -> str:
    """Valida fail-closed o parâmetro CLI ``--fs-type-override`` apenas para testes negativos.

    Rejeita qualquer filesystem suportado para promoção ``G9`` (``ext4``, ``xfs``, ``apfs``,
    ``ntfs``) ou valor fora de ``BLOCKED_G9_FILESYSTEM_TYPES`` / prefixos bloqueados
    (``nfs``, ``smb``, ``cifs``, ``overlay``, ``tmpfs``, ``ramfs``), levantando
    ``IntegrityError(G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION)``.
    """
    if not isinstance(fs_type_override, str) or not fs_type_override.strip():
        raise IntegrityError(
            f"{G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION}: "
            "valor vazio ou inválido para --fs-type-override."
        )
    fs_norm = fs_type_override.strip().lower()
    if not is_allowed_negative_cli_fs_override(fs_norm):
        raise IntegrityError(
            f"{G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION}: "
            f"--fs-type-override={fs_norm!r} não é permitido para promoção G9; "
            "apenas filesystems bloqueados (overlay, tmpfs, ramfs, nfs, smb, cifs) "
            "são aceitos para testes negativos fail-closed."
        )
    return fs_norm


# ---------------------------------------------------------------------------
# Contratos K1–K24 (Benchmarks / Anti-DoS) e J1–J12 (Sonda Nativa de Plataforma)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BenchmarkCaseMetric:
    """Métrica imutável de um caso individual da bateria ``K1–K24``."""

    case_id: str
    category: str
    passed: bool
    measured_value: float
    threshold_value: float
    unit: str
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.case_id, str) or self.case_id not in BENCHMARK_K1_K24_IDS:
            raise IntegrityError(f"INVALID_BENCHMARK_CASE_ID ({self.case_id!r})")
        if not isinstance(self.category, str) or self.category not in BENCHMARK_K1_K24_CATEGORIES:
            raise IntegrityError(f"INVALID_BENCHMARK_CATEGORY ({self.category!r})")
        if not isinstance(self.passed, bool):
            raise IntegrityError(f"BENCHMARK_PASSED_MUST_BE_BOOL ({self.case_id})")
        if not _is_finite_nonneg_number(self.measured_value):
            raise IntegrityError(
                f"INVALID_BENCHMARK_MEASURED_VALUE ({self.case_id}={self.measured_value!r})"
            )
        if not _is_finite_nonneg_number(self.threshold_value):
            raise IntegrityError(
                f"INVALID_BENCHMARK_THRESHOLD_VALUE ({self.case_id}={self.threshold_value!r})"
            )
        if not _is_nonempty_str(self.unit):
            raise IntegrityError(f"INVALID_BENCHMARK_UNIT ({self.case_id})")
        if not isinstance(self.detail, str):
            raise IntegrityError(f"INVALID_BENCHMARK_DETAIL ({self.case_id})")

    def to_dict(self) -> dict[str, Any]:
        """Serializa a métrica do benchmark em dicionário canônico."""
        return {
            "case_id": self.case_id,
            "category": self.category,
            "passed": self.passed,
            "measured_value": round(float(self.measured_value), 6),
            "threshold_value": round(float(self.threshold_value), 6),
            "unit": self.unit,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class BenchmarkK1K24Report:
    """Contrato imutável e determinístico da bateria de benchmarks e anti-DoS ``K1–K24``."""

    cases: tuple[BenchmarkCaseMetric, ...]
    all_passed: bool
    quadratic_regression_detected: bool
    commit_sha: str
    verifier_id: str
    report_sha256: str
    agi_status: str = AGI_STATUS_NOT_DEMONSTRATED
    schema: str = BENCHMARK_K1_K24_SCHEMA
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if self.schema != BENCHMARK_K1_K24_SCHEMA:
            raise IntegrityError(f"INVALID_BENCHMARK_K1_K24_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_BENCHMARK_K1_K24_POLICY ({self.policy_version!r})")
        if self.agi_status != AGI_STATUS_NOT_DEMONSTRATED:
            raise IntegrityError(
                f"AGI_EPISTEMIC_BOUNDARY_VIOLATION (agi_status={self.agi_status!r})"
            )
        if not isinstance(self.cases, tuple):
            raise IntegrityError("BENCHMARK_CASES_MUST_BE_TUPLE")
        for item in self.cases:
            if not isinstance(item, BenchmarkCaseMetric):
                raise IntegrityError(f"INVALID_BENCHMARK_CASE_TYPE ({type(item).__name__})")
        case_ids = tuple(item.case_id for item in self.cases)
        if case_ids != BENCHMARK_K1_K24_IDS:
            raise IntegrityError(
                f"BENCHMARK_K1_K24_CASES_INCOMPLETE_OR_OUT_OF_ORDER (count={len(case_ids)})"
            )
        if not isinstance(self.all_passed, bool):
            raise IntegrityError("BENCHMARK_ALL_PASSED_MUST_BE_BOOL")
        if not isinstance(self.quadratic_regression_detected, bool):
            raise IntegrityError("BENCHMARK_QUADRATIC_REGRESSION_MUST_BE_BOOL")
        computed_all_passed = (
            all(item.passed for item in self.cases) and not self.quadratic_regression_detected
        )
        if self.all_passed != computed_all_passed:
            raise IntegrityError(
                "BENCHMARK_ALL_PASSED_MISMATCH "
                f"(claimed={self.all_passed}, computed={computed_all_passed}, "
                f"quadratic_regression_detected={self.quadratic_regression_detected})"
            )
        if not _is_valid_commit_sha(self.commit_sha):
            raise IntegrityError(f"INVALID_BENCHMARK_COMMIT_SHA ({self.commit_sha!r})")
        if not _is_nonempty_str(self.verifier_id):
            raise IntegrityError("INVALID_BENCHMARK_VERIFIER_ID")
        if not _is_valid_hex64(self.report_sha256):
            raise IntegrityError(f"INVALID_BENCHMARK_REPORT_SHA256 ({self.report_sha256!r})")
        expected_sha = sha256_json(self.unsigned_payload_dict())
        if self.report_sha256 != expected_sha:
            raise IntegrityError(
                f"BENCHMARK_REPORT_SHA256_MISMATCH (expected={expected_sha}, got={self.report_sha256})"
            )

    def unsigned_payload_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico determinístico usado no cálculo de ``report_sha256``."""
        return {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "agi_status": self.agi_status,
            "commit_sha": self.commit_sha,
            "verifier_id": self.verifier_id,
            "all_passed": self.all_passed,
            "quadratic_regression_detected": self.quadratic_regression_detected,
            "cases": [item.to_dict() for item in self.cases],
        }

    def to_dict(self) -> dict[str, Any]:
        """Serializa o relatório ``K1–K24`` completo com seu digest determinístico ``SHA-256``."""
        payload = self.unsigned_payload_dict()
        payload["report_sha256"] = self.report_sha256
        return payload

    def to_g11_evidence_record(
        self,
        *,
        evidence_id: str = "ev-g11-benchmarks-k1-k24",
        artifact_path: str = "g11_adversarial_report.json",
        command: str = "run_benchmarks_k1_k24",
    ) -> EvidenceRecord:
        """Converte o relatório ``K1–K24`` em ``EvidenceRecord`` auditável para o gate ``G11``."""
        return EvidenceRecord(
            evidence_id=evidence_id,
            gate_id=GateId.G11,
            claimed_state=(
                ChecklistItemState.TESTED_PASS
                if self.all_passed
                else ChecklistItemState.TESTED_FAIL
            ),
            artifact_sha256=self.report_sha256,
            artifact_path=artifact_path,
            commit_sha=self.commit_sha,
            verifier_id=self.verifier_id,
            command=command,
            summary=(
                "Bateria K1–K24 aprovada sem regressão quadrática (AGI=NOT_DEMONSTRATED)."
                if self.all_passed
                else "Bateria K1–K24 reprovada fail-closed (limite anti-DoS ou regressão quadrática)."
            ),
            checklist_id=ChecklistId.L,
            manifest_ids=("M22",),
        )

    @classmethod
    def build(
        cls,
        *,
        cases: Sequence[BenchmarkCaseMetric],
        quadratic_regression_detected: bool,
        commit_sha: str,
        verifier_id: str,
    ) -> BenchmarkK1K24Report:
        """Constrói ``BenchmarkK1K24Report`` ordenado por ``K1..K24`` com ``report_sha256`` determinístico."""
        by_id: dict[str, BenchmarkCaseMetric] = {}
        for item in cases:
            if not isinstance(item, BenchmarkCaseMetric):
                raise IntegrityError(f"INVALID_BENCHMARK_CASE_TYPE ({type(item).__name__})")
            if item.case_id in by_id:
                raise IntegrityError(f"DUPLICATE_BENCHMARK_CASE_ID ({item.case_id})")
            by_id[item.case_id] = item
        missing = [cid for cid in BENCHMARK_K1_K24_IDS if cid not in by_id]
        if missing:
            raise IntegrityError(f"MISSING_BENCHMARK_K1_K24_CASES ({','.join(missing)})")
        ordered = tuple(by_id[cid] for cid in BENCHMARK_K1_K24_IDS)
        all_passed = all(item.passed for item in ordered) and not quadratic_regression_detected
        unsigned = {
            "schema": BENCHMARK_K1_K24_SCHEMA,
            "policy_version": POLICY_VERSION,
            "agi_status": AGI_STATUS_NOT_DEMONSTRATED,
            "commit_sha": commit_sha,
            "verifier_id": verifier_id,
            "all_passed": all_passed,
            "quadratic_regression_detected": quadratic_regression_detected,
            "cases": [item.to_dict() for item in ordered],
        }
        return cls(
            cases=ordered,
            all_passed=all_passed,
            quadratic_regression_detected=quadratic_regression_detected,
            commit_sha=commit_sha,
            verifier_id=verifier_id,
            report_sha256=sha256_json(unsigned),
        )

    @classmethod
    def from_dict(cls, data: object) -> BenchmarkK1K24Report:
        """Desserializa e valida fail-closed um ``BenchmarkK1K24Report`` a partir de dicionário."""
        if not isinstance(data, dict):
            raise IntegrityError("BENCHMARK_K1_K24_REPORT_MUST_BE_DICT")
        raw_cases = data.get("cases")
        if not isinstance(raw_cases, list):
            raise IntegrityError("BENCHMARK_K1_K24_CASES_MUST_BE_LIST")
        parsed_cases: list[BenchmarkCaseMetric] = []
        for item in raw_cases:
            if not isinstance(item, dict):
                raise IntegrityError("BENCHMARK_CASE_METRIC_MUST_BE_DICT")
            parsed_cases.append(
                BenchmarkCaseMetric(
                    case_id=item.get("case_id"),  # type: ignore[arg-type]
                    category=item.get("category"),  # type: ignore[arg-type]
                    passed=item.get("passed"),  # type: ignore[arg-type]
                    measured_value=item.get("measured_value"),  # type: ignore[arg-type]
                    threshold_value=item.get("threshold_value"),  # type: ignore[arg-type]
                    unit=item.get("unit"),  # type: ignore[arg-type]
                    detail=item.get("detail", ""),  # type: ignore[arg-type]
                )
            )
        return cls(
            cases=tuple(parsed_cases),
            all_passed=data.get("all_passed"),  # type: ignore[arg-type]
            quadratic_regression_detected=data.get("quadratic_regression_detected"),  # type: ignore[arg-type]
            commit_sha=data.get("commit_sha"),  # type: ignore[arg-type]
            verifier_id=data.get("verifier_id"),  # type: ignore[arg-type]
            report_sha256=data.get("report_sha256"),  # type: ignore[arg-type]
            agi_status=data.get("agi_status", AGI_STATUS_NOT_DEMONSTRATED),  # type: ignore[arg-type]
            schema=data.get("schema", ""),  # type: ignore[arg-type]
            policy_version=data.get("policy_version", ""),  # type: ignore[arg-type]
        )


@dataclass(frozen=True)
class PlatformCheckJResult:
    """Resultado imutável de um item individual da matriz nativa ``J1–J12``."""

    check_id: str
    title: str
    state: ChecklistItemState
    detail: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.check_id, str) or self.check_id not in PLATFORM_J1_J12_IDS:
            raise IntegrityError(f"INVALID_PLATFORM_J_CHECK_ID ({self.check_id!r})")
        if not _is_nonempty_str(self.title):
            raise IntegrityError(f"INVALID_PLATFORM_J_TITLE ({self.check_id})")
        if not isinstance(self.state, ChecklistItemState):
            raise IntegrityError(f"INVALID_PLATFORM_J_STATE ({self.check_id}={self.state!r})")
        if not isinstance(self.detail, str):
            raise IntegrityError(f"INVALID_PLATFORM_J_DETAIL ({self.check_id})")

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado do item ``J1–J12`` em dicionário canônico."""
        return {
            "check_id": self.check_id,
            "title": self.title,
            "state": self.state.value,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class PlatformNativeProbeResult:
    """Contrato imutável da sonda nativa de plataforma ``J1–J12`` para o gate ``G9``.

    Exige filesystem local real suportado (``ext4``, ``xfs``, ``apfs`` ou ``ntfs``) para
    elegibilidade de promoção ``G9`` e recusa fail-closed ``overlay``, ``tmpfs``, ``nfs``,
    ``smb``/``cifs`` e filesystems desconhecidos.
    """

    os_name: Literal["posix", "nt"]
    platform_info: str
    detected_filesystem: str
    target_platform_id: str | None
    g9_promotable: bool
    effective_state: ChecklistItemState
    j1_j12_results: tuple[PlatformCheckJResult, ...]
    commit_sha: str
    verifier_id: str
    probe_sha256: str
    blocking_reasons: tuple[str, ...] = ()
    durability_evidence: PlatformDurabilityEvidence | None = None
    signed_attestation: SignedPlatformAttestation | None = None
    fs_override_used: bool = False
    agi_status: str = AGI_STATUS_NOT_DEMONSTRATED
    schema: str = PLATFORM_NATIVE_PROBE_SCHEMA
    policy_version: str = POLICY_VERSION

    def __post_init__(self) -> None:
        if self.schema != PLATFORM_NATIVE_PROBE_SCHEMA:
            raise IntegrityError(f"INVALID_PLATFORM_NATIVE_PROBE_SCHEMA ({self.schema!r})")
        if self.policy_version != POLICY_VERSION:
            raise IntegrityError(f"INVALID_PLATFORM_NATIVE_PROBE_POLICY ({self.policy_version!r})")
        if self.agi_status != AGI_STATUS_NOT_DEMONSTRATED:
            raise IntegrityError(
                f"AGI_EPISTEMIC_BOUNDARY_VIOLATION (agi_status={self.agi_status!r})"
            )
        if self.os_name not in PLATFORM_ATTESTATION_OS_NAMES:
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_OS_NAME ({self.os_name!r})")
        if not _is_nonempty_str(self.platform_info):
            raise IntegrityError("INVALID_PLATFORM_PROBE_PLATFORM_INFO")
        if not _is_nonempty_str(self.detected_filesystem):
            raise IntegrityError("INVALID_PLATFORM_PROBE_FILESYSTEM")
        if self.detected_filesystem != self.detected_filesystem.strip().lower():
            raise IntegrityError(
                f"PLATFORM_PROBE_FILESYSTEM_MUST_BE_NORMALIZED ({self.detected_filesystem!r})"
            )
        if not isinstance(self.g9_promotable, bool):
            raise IntegrityError("PLATFORM_PROBE_G9_PROMOTABLE_MUST_BE_BOOL")
        if not isinstance(self.fs_override_used, bool):
            raise IntegrityError("PLATFORM_PROBE_FS_OVERRIDE_USED_MUST_BE_BOOL")
        if not isinstance(self.effective_state, ChecklistItemState):
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_STATE ({self.effective_state!r})")
        if not isinstance(self.j1_j12_results, tuple):
            raise IntegrityError("PLATFORM_PROBE_J1_J12_MUST_BE_TUPLE")
        for check in self.j1_j12_results:
            if not isinstance(check, PlatformCheckJResult):
                raise IntegrityError(f"INVALID_PLATFORM_J_CHECK_TYPE ({type(check).__name__})")
        check_ids = tuple(check.check_id for check in self.j1_j12_results)
        if check_ids != PLATFORM_J1_J12_IDS:
            raise IntegrityError(
                f"PLATFORM_J1_J12_INCOMPLETE_OR_OUT_OF_ORDER (count={len(check_ids)})"
            )
        if not isinstance(self.blocking_reasons, tuple) or not all(
            isinstance(r, str) and bool(r.strip()) for r in self.blocking_reasons
        ):
            raise IntegrityError("PLATFORM_PROBE_BLOCKING_REASONS_INVALID")
        if not _is_valid_commit_sha(self.commit_sha):
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_COMMIT_SHA ({self.commit_sha!r})")
        if not _is_nonempty_str(self.verifier_id):
            raise IntegrityError("INVALID_PLATFORM_PROBE_VERIFIER_ID")

        expected_platform_id, fs_supported, _ = classify_g9_filesystem(self.detected_filesystem)
        if fs_supported:
            if self.target_platform_id != expected_platform_id:
                raise IntegrityError(
                    "PLATFORM_PROBE_TARGET_PLATFORM_MISMATCH "
                    f"(expected={expected_platform_id!r}, got={self.target_platform_id!r})"
                )
        else:
            if self.target_platform_id is not None:
                raise IntegrityError(
                    "UNSUPPORTED_FILESYSTEM_MUST_HAVE_NONE_TARGET_PLATFORM "
                    f"(fs={self.detected_filesystem!r}, target={self.target_platform_id!r})"
                )
            if self.g9_promotable:
                raise IntegrityError(
                    f"G9_PROMOTION_FORBIDDEN_FOR_FILESYSTEM ({self.detected_filesystem!r})"
                )
            if self.effective_state not in {
                ChecklistItemState.NOT_ESTABLISHED,
                ChecklistItemState.BLOCKED,
            }:
                raise IntegrityError(
                    "UNSUPPORTED_FILESYSTEM_MUST_BE_NOT_ESTABLISHED_OR_BLOCKED "
                    f"(fs={self.detected_filesystem!r}, state={self.effective_state.value})"
                )

        if self.fs_override_used:
            if self.g9_promotable:
                raise IntegrityError(
                    f"{G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION} "
                    f"(fs={self.detected_filesystem!r})"
                )
            if self.effective_state in {
                ChecklistItemState.TESTED_PASS,
                ChecklistItemState.HOMOLOGATED,
            }:
                raise IntegrityError(
                    f"{G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION} "
                    f"(state={self.effective_state.value})"
                )
            if self.signed_attestation is not None and self.signed_attestation.passed:
                raise IntegrityError(
                    f"{G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION} (signed_attestation.passed=True)"
                )

        all_j_passed = all(c.state is ChecklistItemState.TESTED_PASS for c in self.j1_j12_results)
        if self.g9_promotable:
            if not fs_supported or not all_j_passed:
                raise IntegrityError("G9_PROMOTABLE_REQUIRES_SUPPORTED_FS_AND_ALL_J1_J12_PASS")
            if self.effective_state is not ChecklistItemState.TESTED_PASS:
                raise IntegrityError("G9_PROMOTABLE_REQUIRES_TESTED_PASS_STATE")
        elif self.effective_state in {
            ChecklistItemState.TESTED_PASS,
            ChecklistItemState.HOMOLOGATED,
        }:
            raise IntegrityError(
                "NON_PROMOTABLE_PROBE_CANNOT_CLAIM_CLOSING_STATE "
                f"(fs={self.detected_filesystem!r}, state={self.effective_state.value})"
            )

        if self.durability_evidence is not None:
            if not isinstance(self.durability_evidence, PlatformDurabilityEvidence):
                raise IntegrityError("INVALID_DURABILITY_EVIDENCE_TYPE")
            if not self.g9_promotable and self.durability_evidence.state in {
                ChecklistItemState.TESTED_PASS,
                ChecklistItemState.HOMOLOGATED,
            }:
                raise IntegrityError("NON_PROMOTABLE_DURABILITY_EVIDENCE_FORBIDDEN_CLOSING_STATE")

        if self.signed_attestation is not None:
            if not isinstance(self.signed_attestation, SignedPlatformAttestation):
                raise IntegrityError("INVALID_SIGNED_ATTESTATION_TYPE")
            if not self.g9_promotable and self.signed_attestation.passed:
                raise IntegrityError("NON_PROMOTABLE_ATTESTATION_CANNOT_BE_PASSED")
            if self.signed_attestation.lock_probe_sha256 != self.probe_sha256:
                raise IntegrityError("SIGNED_ATTESTATION_PROBE_SHA256_MISMATCH")

        if not _is_valid_hex64(self.probe_sha256):
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_SHA256 ({self.probe_sha256!r})")
        expected_sha = sha256_json(self.unsigned_payload_dict())
        if self.probe_sha256 != expected_sha:
            raise IntegrityError(
                f"PLATFORM_PROBE_SHA256_MISMATCH (expected={expected_sha}, got={self.probe_sha256})"
            )

    def unsigned_payload_dict(self) -> dict[str, Any]:
        """Retorna o payload canônico determinístico usado no cálculo de ``probe_sha256``."""
        payload: dict[str, Any] = {
            "schema": self.schema,
            "policy_version": self.policy_version,
            "agi_status": self.agi_status,
            "os_name": self.os_name,
            "platform_info": self.platform_info,
            "detected_filesystem": self.detected_filesystem,
            "target_platform_id": self.target_platform_id,
            "g9_promotable": self.g9_promotable,
            "effective_state": self.effective_state.value,
            "commit_sha": self.commit_sha,
            "verifier_id": self.verifier_id,
            "blocking_reasons": list(self.blocking_reasons),
            "j1_j12_results": [c.to_dict() for c in self.j1_j12_results],
        }
        if self.fs_override_used:
            payload["fs_override_used"] = True
        return payload

    def to_dict(self) -> dict[str, Any]:
        """Serializa o resultado completo da sonda nativa ``J1–J12`` com digest ``SHA-256``."""
        payload = self.unsigned_payload_dict()
        payload["probe_sha256"] = self.probe_sha256
        payload["durability_evidence"] = (
            {
                "platform_id": self.durability_evidence.platform_id,
                "state": self.durability_evidence.state.value,
                "artifact_sha256": self.durability_evidence.artifact_sha256,
                "commit_sha": self.durability_evidence.commit_sha,
                "verifier_id": self.durability_evidence.verifier_id,
                "notes": self.durability_evidence.notes,
            }
            if self.durability_evidence is not None
            else None
        )
        payload["signed_attestation"] = (
            self.signed_attestation.to_dict() if self.signed_attestation is not None else None
        )
        return payload

    @classmethod
    def build(
        cls,
        *,
        os_name: Literal["posix", "nt"],
        platform_info: str,
        detected_filesystem: str,
        j1_j12_results: Sequence[PlatformCheckJResult],
        commit_sha: str,
        verifier_id: str,
        blocking_reasons: Sequence[str] = (),
        signer: PrincipalSignerProtocol | None = None,
        fs_override_used: bool = False,
    ) -> PlatformNativeProbeResult:
        """Constrói ``PlatformNativeProbeResult`` determinístico com ``PlatformDurabilityEvidence``."""
        if not isinstance(fs_override_used, bool):
            raise IntegrityError("PLATFORM_PROBE_FS_OVERRIDE_USED_MUST_BE_BOOL")
        fs_norm = (
            detected_filesystem.strip().lower()
            if isinstance(detected_filesystem, str) and detected_filesystem.strip()
            else "unknown"
        )
        by_id: dict[str, PlatformCheckJResult] = {}
        for item in j1_j12_results:
            if not isinstance(item, PlatformCheckJResult):
                raise IntegrityError(f"INVALID_PLATFORM_J_CHECK_TYPE ({type(item).__name__})")
            if item.check_id in by_id:
                raise IntegrityError(f"DUPLICATE_PLATFORM_J_CHECK_ID ({item.check_id})")
            by_id[item.check_id] = item
        missing = [cid for cid in PLATFORM_J1_J12_IDS if cid not in by_id]
        if missing:
            raise IntegrityError(f"MISSING_PLATFORM_J1_J12_CHECKS ({','.join(missing)})")
        ordered = tuple(by_id[cid] for cid in PLATFORM_J1_J12_IDS)

        target_platform_id, fs_supported, fs_reason = classify_g9_filesystem(fs_norm)
        reasons = list(blocking_reasons)
        if not fs_supported:
            reasons.append(fs_reason)
        if fs_override_used:
            reasons.append(G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION)

        all_j_passed = all(c.state is ChecklistItemState.TESTED_PASS for c in ordered)
        any_j_failed = any(c.state is ChecklistItemState.TESTED_FAIL for c in ordered)
        g9_promotable = fs_supported and all_j_passed and not fs_override_used

        if not fs_supported:
            effective_state = (
                ChecklistItemState.BLOCKED
                if (_is_blocked_network_fs(fs_norm) or _is_blocked_ephemeral_g9_fs(fs_norm))
                else ChecklistItemState.NOT_ESTABLISHED
            )
        elif fs_override_used:
            effective_state = ChecklistItemState.BLOCKED
        elif g9_promotable:
            effective_state = ChecklistItemState.TESTED_PASS
        elif any_j_failed:
            effective_state = ChecklistItemState.TESTED_FAIL
        else:
            effective_state = ChecklistItemState.BLOCKED

        dedup_reasons = tuple(dict.fromkeys(r for r in reasons if isinstance(r, str) and r.strip()))
        unsigned: dict[str, Any] = {
            "schema": PLATFORM_NATIVE_PROBE_SCHEMA,
            "policy_version": POLICY_VERSION,
            "agi_status": AGI_STATUS_NOT_DEMONSTRATED,
            "os_name": os_name,
            "platform_info": platform_info,
            "detected_filesystem": fs_norm,
            "target_platform_id": target_platform_id,
            "g9_promotable": g9_promotable,
            "effective_state": effective_state.value,
            "commit_sha": commit_sha,
            "verifier_id": verifier_id,
            "blocking_reasons": list(dedup_reasons),
            "j1_j12_results": [c.to_dict() for c in ordered],
        }
        if fs_override_used:
            unsigned["fs_override_used"] = True
        probe_sha = sha256_json(unsigned)

        signed_att: SignedPlatformAttestation | None = None
        if signer is not None:
            from .nca001_adapter import sign_platform_attestation

            signed_att = sign_platform_attestation(
                os_name=os_name,
                platform_info=platform_info,
                commit_sha=commit_sha,
                executed=True,
                passed=g9_promotable,
                lock_probe_sha256=probe_sha,
                signer=signer,
            )

        durability = PlatformDurabilityEvidence(
            platform_id=target_platform_id if target_platform_id is not None else fs_norm,
            state=effective_state,
            artifact_sha256=probe_sha,
            commit_sha=commit_sha,
            verifier_id=verifier_id,
            notes=(
                f"Sonda nativa J1–J12 aprovada em {target_platform_id} (fs={fs_norm})."
                if g9_promotable
                else (
                    f"Promoção G9 bloqueada fail-closed em fs={fs_norm}: "
                    f"{', '.join(dedup_reasons) or effective_state.value}."
                )
            ),
            signed_attestation=signed_att,
        )

        return cls(
            os_name=os_name,
            platform_info=platform_info,
            detected_filesystem=fs_norm,
            target_platform_id=target_platform_id,
            g9_promotable=g9_promotable,
            effective_state=effective_state,
            j1_j12_results=ordered,
            commit_sha=commit_sha,
            verifier_id=verifier_id,
            probe_sha256=probe_sha,
            blocking_reasons=dedup_reasons,
            durability_evidence=durability,
            signed_attestation=signed_att,
            fs_override_used=fs_override_used,
        )

    @classmethod
    def from_dict(cls, data: object) -> PlatformNativeProbeResult:
        """Desserializa e valida fail-closed um ``PlatformNativeProbeResult`` a partir de dicionário."""
        if not isinstance(data, dict):
            raise IntegrityError("PLATFORM_NATIVE_PROBE_MUST_BE_DICT")
        raw_checks = data.get("j1_j12_results")
        if not isinstance(raw_checks, list):
            raise IntegrityError("PLATFORM_J1_J12_RESULTS_MUST_BE_LIST")
        checks: list[PlatformCheckJResult] = []
        for item in raw_checks:
            if not isinstance(item, dict):
                raise IntegrityError("PLATFORM_J_CHECK_MUST_BE_DICT")
            raw_state = item.get("state")
            try:
                st = ChecklistItemState(raw_state)
            except ValueError as exc:
                raise IntegrityError(f"INVALID_PLATFORM_J_STATE ({raw_state!r})") from exc
            checks.append(
                PlatformCheckJResult(
                    check_id=item.get("check_id"),  # type: ignore[arg-type]
                    title=item.get("title"),  # type: ignore[arg-type]
                    state=st,
                    detail=item.get("detail", ""),  # type: ignore[arg-type]
                )
            )
        raw_eff = data.get("effective_state")
        try:
            eff_state = ChecklistItemState(raw_eff)
        except ValueError as exc:
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_STATE ({raw_eff!r})") from exc

        raw_reasons = data.get("blocking_reasons", [])
        if not isinstance(raw_reasons, list):
            raise IntegrityError("PLATFORM_PROBE_BLOCKING_REASONS_MUST_BE_LIST")

        signed_att: SignedPlatformAttestation | None = None
        raw_att = data.get("signed_attestation")
        if raw_att is not None:
            signed_att = SignedPlatformAttestation.from_dict(raw_att)

        durability: PlatformDurabilityEvidence | None = None
        raw_dur = data.get("durability_evidence")
        if raw_dur is not None:
            if not isinstance(raw_dur, dict):
                raise IntegrityError("INVALID_DURABILITY_EVIDENCE_TYPE")
            raw_dur_state = raw_dur.get("state")
            try:
                dur_state = ChecklistItemState(raw_dur_state)
            except ValueError as exc:
                raise IntegrityError(f"INVALID_PLATFORM_STATE ({raw_dur_state!r})") from exc
            durability = PlatformDurabilityEvidence(
                platform_id=raw_dur.get("platform_id"),  # type: ignore[arg-type]
                state=dur_state,
                artifact_sha256=raw_dur.get("artifact_sha256"),
                commit_sha=raw_dur.get("commit_sha"),
                verifier_id=raw_dur.get("verifier_id"),
                notes=str(raw_dur.get("notes", "")),
                signed_attestation=signed_att,
            )

        return cls(
            os_name=data.get("os_name"),  # type: ignore[arg-type]
            platform_info=data.get("platform_info"),  # type: ignore[arg-type]
            detected_filesystem=data.get("detected_filesystem"),  # type: ignore[arg-type]
            target_platform_id=data.get("target_platform_id"),
            g9_promotable=data.get("g9_promotable"),  # type: ignore[arg-type]
            effective_state=eff_state,
            j1_j12_results=tuple(checks),
            commit_sha=data.get("commit_sha"),  # type: ignore[arg-type]
            verifier_id=data.get("verifier_id"),  # type: ignore[arg-type]
            probe_sha256=data.get("probe_sha256"),  # type: ignore[arg-type]
            blocking_reasons=tuple(raw_reasons),
            durability_evidence=durability,
            signed_attestation=signed_att,
            agi_status=data.get("agi_status", AGI_STATUS_NOT_DEMONSTRATED),  # type: ignore[arg-type]
            schema=data.get("schema", ""),  # type: ignore[arg-type]
            policy_version=data.get("policy_version", ""),  # type: ignore[arg-type]
        )


@runtime_checkable
class PlatformNativeCollectorProtocol(Protocol):
    """Protocolo estrutural de coleta nativa de evidências ``J1–J12`` para ``G9``."""

    def __call__(
        self,
        work_dir: str,
        *,
        commit_sha: str,
        verifier_id: str = ...,
        signer: PrincipalSignerProtocol | None = ...,
        trust_store: AuthorityTrustStoreProtocol | None = ...,
        fs_type_detector: FsTypeDetector | None = ...,
    ) -> PlatformNativeProbeResult: ...


def _validate_evidence_record(record: EvidenceRecord) -> tuple[list[str], bool]:
    """Valida um ``EvidenceRecord`` em O(1).

    Retorna ``(motivos_de_bloqueio, pode_fechar_gate)``.
    """
    reasons: list[str] = []
    expected_checklist = GATE_CATALOG[record.gate_id].checklist_id

    if record.checklist_id is not None and record.checklist_id is not expected_checklist:
        reasons.append(
            f"CHECKLIST_MISMATCH:{record.checklist_id.value}!={expected_checklist.value}"
        )

    if record.platform_id is not None and _is_blocked_network_fs(record.platform_id):
        norm_fs = record.platform_id.strip().lower()
        if record.claimed_state in {
            ChecklistItemState.TESTED_PASS,
            ChecklistItemState.HOMOLOGATED,
            ChecklistItemState.IMPLEMENTED,
            ChecklistItemState.STATIC_VERIFIED,
        }:
            reasons.append(f"NETWORK_FILESYSTEM_NOT_ESTABLISHED:{norm_fs}")

    has_valid_sha = _is_valid_hex64(record.artifact_sha256)
    if record.declared_only and not has_valid_sha:
        reasons.append("DECLARED_ONLY_EVIDENCE_WITHOUT_ARTIFACT_SHA256")
    elif record.declared_only and record.claimed_state in _CLOSING_STATES:
        reasons.append("DECLARED_ONLY_EVIDENCE_FORBIDDEN_FOR_CLOSING")

    if record.claimed_state in _CLOSING_STATES:
        if not has_valid_sha:
            reasons.append("MISSING_REQUIRED_CLOSING_FIELD:artifact_sha256")
        field_values: dict[str, object] = {
            "evidence_id": record.evidence_id,
            "gate_id": record.gate_id,
            "artifact_path": record.artifact_path,
            "verifier_id": record.verifier_id,
            "command": record.command,
            "summary": record.summary,
        }
        for fname in REQUIRED_CLOSING_EVIDENCE_FIELDS:
            if fname == "artifact_sha256":
                continue
            if fname == "commit_sha":
                if not _is_valid_commit_sha(record.commit_sha):
                    reasons.append("MISSING_REQUIRED_CLOSING_FIELD:commit_sha")
                continue
            val = field_values[fname]
            if fname == "gate_id":
                if not isinstance(val, GateId):
                    reasons.append("MISSING_REQUIRED_CLOSING_FIELD:gate_id")
            elif not _is_nonempty_str(val):
                reasons.append(f"MISSING_REQUIRED_CLOSING_FIELD:{fname}")

        if (
            record.gate_id is not GateId.G12
            and record.claimed_state is ChecklistItemState.HOMOLOGATED
        ):
            reasons.append(f"PREMATURE_HOMOLOGATED_CLAIM_ON_PREREQUISITE:{record.gate_id.value}")

    return reasons, (record.claimed_state in _CLOSING_STATES and not reasons)


def _aggregate_gate_evidence(
    gate_id: GateId,
    records: Sequence[EvidenceRecord],
    *,
    expected_commit_sha: str | None = None,
) -> tuple[ChecklistItemState, tuple[str, ...], tuple[str, ...], list[str]]:
    """Agrega evidências de um único gate em O(len(records)).

    Quando ``expected_commit_sha`` é informado, exige ``rec.commit_sha == expected_commit_sha``
    em ``O(1)`` por registro, registrando ``EVIDENCE_COMMIT_SHA_MISMATCH:<evidence_id>`` e
    rebaixando o gate para ``BLOCKED`` (preservando ``TESTED_FAIL`` caso já tenha falhado).
    """
    evidence_ids: list[str] = []
    artifact_shas: list[str] = []
    reasons: list[str] = []

    has_fail = False
    has_block = False
    best_state = ChecklistItemState.NOT_STARTED
    best_rank = -1

    for rec in records:
        if _is_nonempty_str(rec.evidence_id):
            evidence_ids.append(rec.evidence_id)
        if _is_valid_hex64(rec.artifact_sha256) and rec.artifact_sha256 is not None:
            artifact_shas.append(rec.artifact_sha256)

        rec_reasons, can_close = _validate_evidence_record(rec)
        if rec_reasons:
            reasons.extend(rec_reasons)
            has_block = True

        if expected_commit_sha is not None and rec.commit_sha != expected_commit_sha:
            reasons.append(f"{EVIDENCE_COMMIT_SHA_MISMATCH_PREFIX}:{rec.evidence_id or '<sem_id>'}")
            has_block = True

        if rec.claimed_state is ChecklistItemState.TESTED_FAIL:
            has_fail = True
            reasons.append(f"EVIDENCE_TESTED_FAIL:{rec.evidence_id or '<sem_id>'}")
        elif rec.claimed_state is ChecklistItemState.BLOCKED:
            has_block = True
            reasons.append(f"EVIDENCE_BLOCKED:{rec.evidence_id or '<sem_id>'}")
        elif rec.claimed_state in _CLOSING_STATES:
            if can_close:
                rank = _NON_FAILING_PRE_PASS_RANK[ChecklistItemState.TESTED_PASS]
                if rank > best_rank:
                    best_rank = rank
                    best_state = ChecklistItemState.TESTED_PASS
            else:
                has_block = True
        else:
            rank = _NON_FAILING_PRE_PASS_RANK.get(rec.claimed_state, 0)
            if rank > best_rank:
                best_rank = rank
                best_state = rec.claimed_state

    if has_fail:
        effective_state = ChecklistItemState.TESTED_FAIL
    elif has_block:
        effective_state = ChecklistItemState.BLOCKED
    else:
        effective_state = best_state

    return (
        effective_state,
        tuple(evidence_ids),
        tuple(dict.fromkeys(artifact_shas)),
        list(dict.fromkeys(reasons)),
    )


def _evaluate_g9_platforms(
    g9_platforms: Sequence[PlatformDurabilityEvidence],
    g9_evidence: Sequence[EvidenceRecord],
    *,
    trust_store: AuthorityTrustStoreProtocol | None = None,
    expected_commit_sha: str | None = None,
    platform_probes: Sequence[PlatformNativeProbeResult] = (),
) -> tuple[
    dict[str, ChecklistItemState],
    dict[str, str],
    list[str],
    bool,
    bool,
    list[str],
]:
    """Avalia a matriz de 4 plataformas obrigatórias de ``G9`` e bloqueio NFS/SMB em O(P + E_G9 + S)."""
    platform_entries: dict[str, list[PlatformDurabilityEvidence]] = {}
    network_fs_status: dict[str, str] = {
        "nfs": NETWORK_FS_SUPPORT_STATUS,
        "smb": NETWORK_FS_SUPPORT_STATUS,
    }
    blocking_reasons: list[str] = []
    extra_shas: list[str] = []
    has_fail = False
    has_block = False

    for entry in g9_platforms:
        if not isinstance(entry, PlatformDurabilityEvidence):
            raise IntegrityError(f"INVALID_PLATFORM_EVIDENCE_TYPE ({type(entry).__name__})")
        norm_plat = entry.platform_id.strip().lower()
        platform_entries.setdefault(norm_plat, []).append(entry)

    # Ingestão direta de PlatformNativeProbeResult em O(len(platform_probes))
    for probe in platform_probes:
        if not isinstance(probe, PlatformNativeProbeResult):
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_TYPE ({type(probe).__name__})")
        if _is_valid_hex64(probe.probe_sha256):
            extra_shas.append(probe.probe_sha256)
        expected_plat, fs_supported, fs_reason = classify_g9_filesystem(probe.detected_filesystem)
        if probe.durability_evidence is not None:
            dur_entry = probe.durability_evidence
            if dur_entry.signed_attestation is None and probe.signed_attestation is not None:
                dur_entry = PlatformDurabilityEvidence(
                    platform_id=dur_entry.platform_id,
                    state=dur_entry.state,
                    artifact_sha256=dur_entry.artifact_sha256,
                    commit_sha=dur_entry.commit_sha,
                    verifier_id=dur_entry.verifier_id,
                    notes=dur_entry.notes,
                    signed_attestation=probe.signed_attestation,
                )
            norm_plat = dur_entry.platform_id.strip().lower()
            platform_entries.setdefault(norm_plat, []).append(dur_entry)
        elif fs_supported and expected_plat is not None:
            platform_entries.setdefault(expected_plat, []).append(
                PlatformDurabilityEvidence(
                    platform_id=expected_plat,
                    state=probe.effective_state,
                    artifact_sha256=probe.probe_sha256,
                    commit_sha=probe.commit_sha,
                    verifier_id=probe.verifier_id,
                    notes=f"Sonda nativa J1–J12 em {expected_plat} (fs={probe.detected_filesystem}).",
                    signed_attestation=probe.signed_attestation,
                )
            )

        if not fs_supported:
            has_block = True
            blocking_reasons.append(fs_reason)
            if _is_blocked_network_fs(probe.detected_filesystem):
                network_fs_status[probe.detected_filesystem.strip().lower()] = (
                    NETWORK_FS_SUPPORT_STATUS
                )

        if not probe.g9_promotable:
            blocking_reasons.extend(probe.blocking_reasons)
            if probe.effective_state is ChecklistItemState.TESTED_FAIL:
                has_fail = True
                if not probe.blocking_reasons:
                    blocking_reasons.append(
                        f"G9_PLATFORM_PROBE_FAILED:{probe.target_platform_id or probe.detected_filesystem}"
                    )
            else:
                has_block = True
                if not probe.blocking_reasons and fs_supported:
                    blocking_reasons.append(
                        f"G9_PLATFORM_PROBE_NOT_PROMOTABLE:{probe.target_platform_id or probe.detected_filesystem}"
                    )

    # Incorpora evidências de G9 que indiquem platform_id sem re-varrer outras listas
    for rec in g9_evidence:
        if rec.platform_id is not None and rec.platform_id.strip():
            norm_plat = rec.platform_id.strip().lower()
            platform_entries.setdefault(norm_plat, []).append(
                PlatformDurabilityEvidence(
                    platform_id=norm_plat,
                    state=rec.claimed_state,
                    artifact_sha256=rec.artifact_sha256,
                    commit_sha=rec.commit_sha,
                    verifier_id=rec.verifier_id,
                    notes=rec.summary,
                )
            )

    # Verifica tentativa de promoção de filesystems de rede (NFS/SMB/CIFS) ou efêmeros (overlay/tmpfs)
    for norm_plat, entries in platform_entries.items():
        if _is_blocked_network_fs(norm_plat):
            network_fs_status[norm_plat] = NETWORK_FS_SUPPORT_STATUS
            for entry in entries:
                if entry.state in {
                    ChecklistItemState.TESTED_PASS,
                    ChecklistItemState.HOMOLOGATED,
                    ChecklistItemState.IMPLEMENTED,
                    ChecklistItemState.STATIC_VERIFIED,
                }:
                    blocking_reasons.append(f"G9_NETWORK_FS_NOT_ESTABLISHED:{norm_plat}")
                    has_block = True
        elif _is_blocked_ephemeral_g9_fs(norm_plat):
            for entry in entries:
                if entry.state in {
                    ChecklistItemState.TESTED_PASS,
                    ChecklistItemState.HOMOLOGATED,
                    ChecklistItemState.IMPLEMENTED,
                    ChecklistItemState.STATIC_VERIFIED,
                }:
                    blocking_reasons.append(f"G9_UNSUPPORTED_EPHEMERAL_FS_BLOCKED:{norm_plat}")
                    has_block = True

    g9_matrix: dict[str, ChecklistItemState] = {}
    for req_plat in REQUIRED_G9_PLATFORMS:
        entries = platform_entries.get(req_plat, [])
        if not entries:
            g9_matrix[req_plat] = ChecklistItemState.NOT_STARTED
            blocking_reasons.append(f"G9_PLATFORM_INCOMPLETE:{req_plat}")
            continue

        plat_fail = False
        plat_block = False
        plat_best = ChecklistItemState.NOT_STARTED
        plat_rank = -1

        for entry in entries:
            if _is_valid_hex64(entry.artifact_sha256) and entry.artifact_sha256 is not None:
                extra_shas.append(entry.artifact_sha256)
            if entry.state is ChecklistItemState.TESTED_FAIL:
                plat_fail = True
                blocking_reasons.append(f"G9_PLATFORM_TESTED_FAIL:{req_plat}")
            elif entry.state is ChecklistItemState.BLOCKED:
                plat_block = True
                blocking_reasons.append(f"G9_PLATFORM_BLOCKED:{req_plat}")
            elif entry.state in _CLOSING_STATES:
                missing_fields: list[str] = []
                if not _is_valid_hex64(entry.artifact_sha256):
                    missing_fields.append("artifact_sha256")
                if not _is_valid_commit_sha(entry.commit_sha):
                    missing_fields.append("commit_sha")
                if not _is_nonempty_str(entry.verifier_id):
                    missing_fields.append("verifier_id")
                if missing_fields:
                    plat_block = True
                    for mf in missing_fields:
                        blocking_reasons.append(f"G9_PLATFORM_MISSING_FIELD:{req_plat}:{mf}")
                elif entry.signed_attestation is None:
                    plat_block = True
                    blocking_reasons.append(f"G9_PLATFORM_ATTESTATION_REQUIRED:{req_plat}")
                elif trust_store is None:
                    plat_block = True
                    blocking_reasons.append(f"G9_PLATFORM_ATTESTATION_INVALID:{req_plat}")
                else:
                    expected_os = _G9_PLATFORM_EXPECTED_OS[req_plat]
                    resolved_commit = (
                        expected_commit_sha if expected_commit_sha is not None else entry.commit_sha
                    )
                    try:
                        verified_att = verify_platform_attestation(
                            entry.signed_attestation,
                            trust_store,
                            expected_os_name=expected_os,
                            expected_commit_sha=resolved_commit,
                        )
                    except (IntegrityError, AdjudicationError):
                        plat_block = True
                        blocking_reasons.append(f"G9_PLATFORM_ATTESTATION_INVALID:{req_plat}")
                    else:
                        if (
                            not verified_att.executed
                            or not verified_att.passed
                            or verified_att.lock_probe_sha256 != entry.artifact_sha256
                            or verified_att.commit_sha != entry.commit_sha
                        ):
                            plat_block = True
                            blocking_reasons.append(f"G9_PLATFORM_ATTESTATION_INVALID:{req_plat}")
                        else:
                            rank = _NON_FAILING_PRE_PASS_RANK[ChecklistItemState.TESTED_PASS]
                            if rank > plat_rank:
                                plat_rank = rank
                                plat_best = ChecklistItemState.TESTED_PASS
            else:
                rank = _NON_FAILING_PRE_PASS_RANK.get(entry.state, 0)
                if rank > plat_rank:
                    plat_rank = rank
                    plat_best = entry.state

        if plat_fail:
            g9_matrix[req_plat] = ChecklistItemState.TESTED_FAIL
            has_fail = True
        elif plat_block:
            g9_matrix[req_plat] = ChecklistItemState.BLOCKED
            has_block = True
        else:
            g9_matrix[req_plat] = plat_best
            if plat_best is not ChecklistItemState.TESTED_PASS:
                blocking_reasons.append(f"G9_PLATFORM_INCOMPLETE:{req_plat}")

    return (
        g9_matrix,
        network_fs_status,
        list(dict.fromkeys(blocking_reasons)),
        has_fail,
        has_block,
        list(dict.fromkeys(extra_shas)),
    )


def _validate_g12_approval(
    approval: G12ApprovalRecord | None,
    *,
    trust_store: AuthorityTrustStoreProtocol | None = None,
    expected_commit_sha: str | None = None,
) -> list[str]:
    """Valida fail-closed o registro de aprovação independente do gate ``G12``."""
    if approval is None:
        return ["G12_INDEPENDENT_APPROVAL_REQUIRED"]
    if not isinstance(approval, G12ApprovalRecord):
        raise IntegrityError(f"INVALID_G12_APPROVAL_TYPE ({type(approval).__name__})")

    reasons: list[str] = []
    if not _is_nonempty_str(approval.author_id):
        reasons.append("G12_MISSING_OR_INVALID_APPROVAL_FIELD:author_id")
    if not _is_nonempty_str(approval.executor_id):
        reasons.append("G12_MISSING_OR_INVALID_APPROVAL_FIELD:executor_id")
    if not _is_nonempty_str(approval.approver_id):
        reasons.append("G12_MISSING_OR_INVALID_APPROVAL_FIELD:approver_id")
    if not _is_nonempty_str(approval.scope_statement):
        reasons.append("G12_MISSING_OR_INVALID_APPROVAL_FIELD:scope_statement")
    if not _is_valid_hex64(approval.artifact_sha256):
        reasons.append("G12_MISSING_OR_INVALID_APPROVAL_FIELD:artifact_sha256")
    if not _is_valid_commit_sha(approval.commit_sha):
        reasons.append("G12_MISSING_OR_INVALID_APPROVAL_FIELD:commit_sha")

    if _is_nonempty_str(approval.approver_id):
        approver_norm = approval.approver_id.strip().lower()
        author_norm = (
            approval.author_id.strip().lower() if isinstance(approval.author_id, str) else ""
        )
        executor_norm = (
            approval.executor_id.strip().lower() if isinstance(approval.executor_id, str) else ""
        )
        if approver_norm == author_norm or approver_norm == executor_norm:
            reasons.append("G12_SELF_APPROVAL_FORBIDDEN")

    has_sig_fields = (
        _is_nonempty_str(approval.signature_hex)
        and _is_nonempty_str(approval.approver_public_key_hex)
        and _is_nonempty_str(approval.signature_domain)
    )
    if not has_sig_fields:
        reasons.append("G12_APPROVAL_SIGNATURE_REQUIRED")
    if trust_store is None:
        reasons.append("G12_APPROVAL_TRUST_STORE_REQUIRED")

    if has_sig_fields and trust_store is not None and not reasons:
        try:
            verify_g12_approval(
                approval,
                trust_store,
                expected_commit_sha=expected_commit_sha,
            )
        except IntegrityError as exc:
            err_msg = str(exc)
            if err_msg == "G12_SELF_APPROVAL_FORBIDDEN":
                reasons.append("G12_SELF_APPROVAL_FORBIDDEN")
            elif err_msg == "G12_APPROVAL_SIGNATURE_REQUIRED":
                reasons.append("G12_APPROVAL_SIGNATURE_REQUIRED")
            elif err_msg == "G12_APPROVAL_TRUST_STORE_REQUIRED":
                reasons.append("G12_APPROVAL_TRUST_STORE_REQUIRED")
            else:
                reasons.append("G12_APPROVAL_SIGNATURE_INVALID")

    return reasons


def _evaluate_g8_manifest_verification(
    effective_state: ChecklistItemState,
    manifest_verification: V0617ManifestVerificationResult,
) -> tuple[ChecklistItemState, list[str], list[str]]:
    """Aplica regras contratuais fail-closed de ``MANIFEST.sha256`` sobre o gate ``G8``.

    Bloqueia ``G8`` quando ``manifest_verification.unmanifested_files`` não estiver vazio,
    quando houver avisos de verificação ou quando a verificação não comprovar nenhum arquivo.
    """
    reasons: list[str] = []
    details: list[str] = []
    state = effective_state

    if not manifest_verification.verified_files:
        state = ChecklistItemState.TESTED_FAIL
        reasons.append("G8_MANIFEST_VERIFICATION_FAILED:NO_VERIFIED_FILES")
        details.append("Verificação de MANIFEST.sha256 falhou: nenhum arquivo verificado.")

    if manifest_verification.unmanifested_files:
        if state is not ChecklistItemState.TESTED_FAIL:
            state = ChecklistItemState.BLOCKED
        reasons.append(
            "G8_MANIFEST_UNMANIFESTED_FILES:" + ",".join(manifest_verification.unmanifested_files)
        )
        details.append(
            f"MANIFEST.sha256 bloqueado em G8: {len(manifest_verification.unmanifested_files)} "
            "arquivo(s) não manifestado(s) encontrado(s)."
        )
    elif manifest_verification.warnings:
        if state is not ChecklistItemState.TESTED_FAIL:
            state = ChecklistItemState.BLOCKED
        reasons.append(
            "G8_MANIFEST_VERIFICATION_WARNINGS:" + ",".join(manifest_verification.warnings)
        )
        details.append(
            f"MANIFEST.sha256 bloqueado em G8 por {len(manifest_verification.warnings)} "
            "aviso(s) de verificação."
        )
    elif manifest_verification.verified_files:
        details.append(
            f"MANIFEST.sha256 verificado integralmente em G8 "
            f"({len(manifest_verification.verified_files)} arquivo(s) verificado(s), "
            "0 arquivo(s) não manifestado(s))."
        )

    return state, reasons, details


def _evaluate_g11_adversarial_report(
    effective_state: ChecklistItemState,
    adversarial_report: AdversarialCoverageReport,
    *,
    expected_commit_sha: str | None = None,
) -> tuple[ChecklistItemState, list[str], list[str]]:
    """Aplica regras contratuais fail-closed do catálogo ``T-001..T-115`` sobre ``G11``.

    ``G11`` só pode manter ``TESTED_PASS`` quando ``tested_pass_count == 115`` e
    ``failed_ids == ()`` (sem casos bloqueados ou pendentes em ``NOT_STARTED``).
    Quando ``expected_commit_sha`` é informado, exige ``adversarial_report.commit_sha == expected_commit_sha``;
    caso ausente ou divergente, rebaixa ``G11`` para ``BLOCKED`` (preservando ``TESTED_FAIL``)
    com ``G11_ADVERSARIAL_COMMIT_SHA_MISSING`` ou ``G11_ADVERSARIAL_COMMIT_SHA_MISMATCH``.
    """
    reasons: list[str] = []
    details: list[str] = []
    state = effective_state

    commit_missing = expected_commit_sha is not None and adversarial_report.commit_sha is None
    commit_mismatch = (
        expected_commit_sha is not None
        and adversarial_report.commit_sha is not None
        and adversarial_report.commit_sha != expected_commit_sha
    )
    commit_blocked = commit_missing or commit_mismatch

    if adversarial_report.failed_ids or adversarial_report.tested_fail_count > 0:
        state = ChecklistItemState.TESTED_FAIL
        reasons.append(
            f"G11_ADVERSARIAL_TESTED_FAIL:"
            f"{adversarial_report.tested_fail_count}/{ADVERSARIAL_CATALOG_TOTAL_CASES}"
        )
        details.append(
            f"Catálogo adversarial T-001..T-115 reprovado em G11: "
            f"{adversarial_report.tested_fail_count} falha(s)."
        )
    elif adversarial_report.blocked_ids or adversarial_report.blocked_count > 0:
        if state is not ChecklistItemState.TESTED_FAIL:
            state = ChecklistItemState.BLOCKED
        reasons.append(
            f"G11_ADVERSARIAL_BLOCKED:"
            f"{adversarial_report.blocked_count}/{ADVERSARIAL_CATALOG_TOTAL_CASES}"
        )
        details.append(
            f"Catálogo adversarial T-001..T-115 bloqueado em G11: "
            f"{adversarial_report.blocked_count} caso(s) bloqueado(s)."
        )
    elif (
        adversarial_report.tested_pass_count != ADVERSARIAL_CATALOG_TOTAL_CASES
        or adversarial_report.not_started_ids
    ):
        reasons.append(
            f"G11_ADVERSARIAL_COVERAGE_INCOMPLETE:"
            f"{adversarial_report.tested_pass_count}/{ADVERSARIAL_CATALOG_TOTAL_CASES}"
        )
        if adversarial_report.tested_pass_count > 0:
            if state not in {ChecklistItemState.TESTED_FAIL, ChecklistItemState.BLOCKED}:
                state = ChecklistItemState.PARTIAL
            details.append(
                f"Cobertura adversarial parcial em G11: "
                f"{adversarial_report.tested_pass_count}/{ADVERSARIAL_CATALOG_TOTAL_CASES} "
                f"em TESTED_PASS (exige {ADVERSARIAL_CATALOG_TOTAL_CASES}/"
                f"{ADVERSARIAL_CATALOG_TOTAL_CASES} sem falhas)."
            )
        else:
            if state is ChecklistItemState.TESTED_PASS:
                state = ChecklistItemState.BLOCKED
            elif state not in {ChecklistItemState.TESTED_FAIL, ChecklistItemState.BLOCKED}:
                state = ChecklistItemState.NOT_STARTED
            details.append(
                f"Catálogo adversarial T-001..T-115 sem execuções aprovadas em G11 "
                f"(0/{ADVERSARIAL_CATALOG_TOTAL_CASES})."
            )
    elif not commit_blocked:
        details.append(
            f"Catálogo adversarial T-001..T-115 completo aprovado em G11 "
            f"({ADVERSARIAL_CATALOG_TOTAL_CASES}/{ADVERSARIAL_CATALOG_TOTAL_CASES}, failed_ids=())."
        )

    if commit_missing:
        if state is not ChecklistItemState.TESTED_FAIL:
            state = ChecklistItemState.BLOCKED
        reasons.append(G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE)
        details.append(
            "Catálogo adversarial T-001..T-115 bloqueado em G11 por ausência de commit_sha "
            f"(esperado={expected_commit_sha}, recebido=None)."
        )
    elif commit_mismatch:
        if state is not ChecklistItemState.TESTED_FAIL:
            state = ChecklistItemState.BLOCKED
        reasons.append(G11_ADVERSARIAL_COMMIT_SHA_MISMATCH_CODE)
        details.append(
            "Catálogo adversarial T-001..T-115 bloqueado em G11 por divergência de commit_sha "
            f"(esperado={expected_commit_sha}, recebido={adversarial_report.commit_sha})."
        )

    return state, reasons, details


def _evaluate_g11_benchmark_report(
    effective_state: ChecklistItemState,
    benchmark_report: BenchmarkK1K24Report,
    *,
    expected_commit_sha: str | None = None,
) -> tuple[ChecklistItemState, list[str], list[str]]:
    """Aplica regras contratuais fail-closed da bateria ``K1–K24`` sobre o gate ``G11``.

    Rebaixa ``G11`` para ``TESTED_FAIL`` sempre que ``quadratic_regression_detected`` for
    ``True`` ou ``not all_passed``, em tempo ``O(K)`` (``K=24``). Quando
    ``expected_commit_sha`` é informado e diverge de ``benchmark_report.commit_sha``,
    rebaixa ``G11`` para ``BLOCKED`` (preservando ``TESTED_FAIL`` se já falhou) com
    o código ``G11_BENCHMARK_COMMIT_SHA_MISMATCH``.
    """
    reasons: list[str] = []
    details: list[str] = []
    state = effective_state

    commit_mismatch = (
        expected_commit_sha is not None and benchmark_report.commit_sha != expected_commit_sha
    )
    failed_case_ids = [case.case_id for case in benchmark_report.cases if not case.passed]
    if benchmark_report.quadratic_regression_detected or not benchmark_report.all_passed:
        state = ChecklistItemState.TESTED_FAIL
        if benchmark_report.quadratic_regression_detected:
            reasons.append("G11_QUADRATIC_REGRESSION_DETECTED")
            details.append(
                "Regressão quadrática detectada na bateria K1–K24: gate G11 reprovado fail-closed."
            )
        if not benchmark_report.all_passed:
            reasons.append("G11_BENCHMARK_K1_K24_FAILED")
            if failed_case_ids:
                details.append(
                    "Bateria K1–K24 reprovada em G11 "
                    f"(casos com falha: {','.join(failed_case_ids)})."
                )
            elif not benchmark_report.quadratic_regression_detected:
                details.append("Bateria K1–K24 reprovada fail-closed em G11.")
    elif not commit_mismatch:
        details.append(
            "Bateria de benchmarks e anti-DoS K1–K24 aprovada em G11 "
            "(24/24 casos aprovados, sem regressão quadrática)."
        )

    if commit_mismatch:
        if state is not ChecklistItemState.TESTED_FAIL:
            state = ChecklistItemState.BLOCKED
        reasons.append(G11_BENCHMARK_COMMIT_SHA_MISMATCH_CODE)
        details.append(
            "Bateria K1–K24 bloqueada em G11 por divergência de commit_sha "
            f"(esperado={expected_commit_sha}, recebido={benchmark_report.commit_sha})."
        )

    return state, reasons, details


# ---------------------------------------------------------------------------
# API pública de avaliação determinística O(G + E) e inspeção do baseline
# ---------------------------------------------------------------------------


def evaluate_homologation_matrix(
    evidence: Sequence[EvidenceRecord],
    *,
    g9_platforms: Sequence[PlatformDurabilityEvidence] = (),
    g12_approval: G12ApprovalRecord | None = None,
    nca001_adapter: NCA001LedgerAdapter | None = None,
    anti_rollback_verdict: NCA001AntiRollbackGateResult | None = None,
    platform_lock_work_dir: str | None = None,
    platform_lock_result: tuple[NCA001GateStatus, dict[str, str], str] | None = None,
    windows_attestation: SignedPlatformAttestation | str | bytes | None = None,
    posix_attestation: SignedPlatformAttestation | str | bytes | None = None,
    trust_store: AuthorityTrustStoreProtocol | None = None,
    expected_commit_sha: str | None = None,
    fs_type_detector: FsTypeDetector | None = None,
    adversarial_report: AdversarialCoverageReport | None = None,
    manifest_verification: V0617ManifestVerificationResult | None = None,
    benchmark_report: BenchmarkK1K24Report | None = None,
    platform_probes: Sequence[PlatformNativeProbeResult] = (),
) -> HomologationMatrixReport:
    """Avalia deterministicamente a matriz de homologação ``G0–G12`` em tempo ``O(G + E + P + K)``.

    Rejeita evidência declarada sem ``artifact_sha256`` válido, bloqueia fechamento
    sem qualquer campo obrigatório, impõe amarração uniforme ao ``expected_commit_sha``
    em ``G0–G12`` (emitindo ``EVIDENCE_COMMIT_SHA_MISMATCH:<evidence_id>`` para
    ``EvidenceRecord`` divergentes e ``G11_BENCHMARK_COMMIT_SHA_MISMATCH`` para
    ``BenchmarkK1K24Report`` divergente em ``G11``), impõe ``NFS/SMB = NOT_ESTABLISHED``,
    exige as 4 plataformas em ``G9`` (ingerindo ``platform_probes`` fail-closed), bloqueia
    ``G8`` quando ``MANIFEST.sha256`` contiver arquivos não manifestados ou falhar, exige
    ``115/115`` sem falhas em ``G11`` quando ``adversarial_report`` for fornecido,
    reprova ``G11`` em caso de falha ou regressão quadrática em ``benchmark_report``,
    bloqueia auto-aprovação em ``G12`` e preserva ``agi_status == "NOT_DEMONSTRATED"``.
    """
    if adversarial_report is not None and not isinstance(
        adversarial_report, AdversarialCoverageReport
    ):
        raise IntegrityError(
            f"INVALID_ADVERSARIAL_REPORT_TYPE ({type(adversarial_report).__name__})"
        )
    if manifest_verification is not None and not isinstance(
        manifest_verification, V0617ManifestVerificationResult
    ):
        raise IntegrityError(
            f"INVALID_MANIFEST_VERIFICATION_TYPE ({type(manifest_verification).__name__})"
        )
    if benchmark_report is not None and not isinstance(benchmark_report, BenchmarkK1K24Report):
        raise IntegrityError(f"INVALID_BENCHMARK_REPORT_TYPE ({type(benchmark_report).__name__})")
    if isinstance(platform_probes, (str, bytes)) or not isinstance(platform_probes, Sequence):
        raise IntegrityError(f"INVALID_PLATFORM_PROBES_TYPE ({type(platform_probes).__name__})")
    for probe in platform_probes:
        if not isinstance(probe, PlatformNativeProbeResult):
            raise IntegrityError(f"INVALID_PLATFORM_PROBE_TYPE ({type(probe).__name__})")
    # 1. Indexação única O(E) por GateId (zero varreduras quadráticas)
    evidence_by_gate: dict[GateId, list[EvidenceRecord]] = {gid: [] for gid in ALL_GATE_IDS}
    for rec in evidence:
        if not isinstance(rec, EvidenceRecord):
            raise IntegrityError(f"INVALID_EVIDENCE_RECORD_TYPE ({type(rec).__name__})")
        evidence_by_gate[rec.gate_id].append(rec)

    # 2. Consumo direto dos vereditos reais de NCA001LedgerAdapter e evaluate_platform_lock_matrix()
    resolved_ar: NCA001AntiRollbackGateResult | None = (
        nca001_adapter.evaluate_anti_rollback_gate_verdict()
        if nca001_adapter is not None
        else anti_rollback_verdict
    )
    resolved_lock: tuple[NCA001GateStatus, dict[str, str], str] | None
    if platform_lock_result is not None:
        resolved_lock = platform_lock_result
    elif platform_lock_work_dir is not None:
        resolved_lock = evaluate_platform_lock_matrix(
            platform_lock_work_dir,
            windows_attestation=windows_attestation,
            posix_attestation=posix_attestation,
            trust_store=trust_store,
            expected_commit_sha=expected_commit_sha,
            fs_type_detector=fs_type_detector,
        )
    else:
        resolved_lock = None

    # 3. Avaliação dos pré-requisitos G0–G11 em O(G + E)
    gate_verdicts: dict[GateId, GateVerdict] = {}
    all_blocking_reasons: list[str] = []

    g9_matrix, network_fs_status, g9_plat_reasons, g9_plat_fail, g9_plat_block, g9_plat_shas = (
        _evaluate_g9_platforms(
            g9_platforms,
            evidence_by_gate[GateId.G9],
            trust_store=trust_store,
            expected_commit_sha=expected_commit_sha,
            platform_probes=platform_probes,
        )
    )

    for gid in PREREQUISITE_GATE_IDS:
        desc = GATE_CATALOG[gid]
        base_state, ev_ids, art_shas, reasons = _aggregate_gate_evidence(
            gid,
            evidence_by_gate[gid],
            expected_commit_sha=expected_commit_sha,
        )
        effective_state = base_state
        detail_parts: list[str] = []

        # Integração real de G2/G10 com NCA001LedgerAdapter
        if gid is GateId.G2 and resolved_ar is not None:
            if not resolved_ar.approved or resolved_ar.g2_status != "PASS":
                effective_state = ChecklistItemState.TESTED_FAIL
                reasons.append("G2_ANTI_ROLLBACK_VERDICT_FAIL")
                detail_parts.append(
                    f"NCA001LedgerAdapter reprovou G2 (perfil={resolved_ar.deployment_profile}, "
                    f"escopo={resolved_ar.deployment_scope})."
                )
            else:
                detail_parts.append(
                    f"NCA001LedgerAdapter aprovou G2 com testemunha ativa "
                    f"(min_epoch={resolved_ar.witness_min_epoch})."
                )

        if gid is GateId.G10 and resolved_ar is not None:
            if not resolved_ar.approved or resolved_ar.g10_status != "APPROVED":
                if effective_state is not ChecklistItemState.TESTED_FAIL:
                    effective_state = ChecklistItemState.BLOCKED
                reasons.append("G10_DEPLOYMENT_SCOPE_NOT_APPROVED")
                detail_parts.append(f"Escopo {resolved_ar.deployment_scope} não aprovado para G10.")
            else:
                detail_parts.append(
                    f"Escopo controlado {resolved_ar.deployment_profile} aprovado para G10."
                )

        # Integração real de G3 com evaluate_platform_lock_matrix()
        if gid is GateId.G3 and resolved_lock is not None:
            lock_status, lock_matrix, lock_detail = resolved_lock
            detail_parts.append(lock_detail)
            if lock_matrix.get("nfs_negative") != "PASS":
                effective_state = ChecklistItemState.TESTED_FAIL
                reasons.append("G3_NFS_NEGATIVE_FAILED")
            elif lock_status is NCA001GateStatus.FAIL:
                effective_state = ChecklistItemState.TESTED_FAIL
                reasons.append("G3_PLATFORM_LOCK_MATRIX_FAIL")
            elif lock_status is NCA001GateStatus.PARTIAL:
                if effective_state not in {
                    ChecklistItemState.TESTED_FAIL,
                    ChecklistItemState.BLOCKED,
                }:
                    effective_state = ChecklistItemState.PARTIAL
                reasons.append("G3_PLATFORM_LOCK_MATRIX_PARTIAL")
            elif lock_status is NCA001GateStatus.NOT_EXECUTED:
                if effective_state not in {
                    ChecklistItemState.TESTED_FAIL,
                    ChecklistItemState.BLOCKED,
                }:
                    effective_state = ChecklistItemState.NOT_STARTED
                reasons.append("G3_PLATFORM_LOCK_MATRIX_NOT_EXECUTED")

        # Integração real de G8 com V0617ManifestVerificationResult (MANIFEST.sha256)
        if gid is GateId.G8 and manifest_verification is not None:
            effective_state, g8_mf_reasons, g8_mf_details = _evaluate_g8_manifest_verification(
                effective_state, manifest_verification
            )
            reasons.extend(g8_mf_reasons)
            detail_parts.extend(g8_mf_details)

        # Integração real de G11 com AdversarialCoverageReport (T-001..T-115)
        if gid is GateId.G11 and adversarial_report is not None:
            effective_state, g11_adv_reasons, g11_adv_details = _evaluate_g11_adversarial_report(
                effective_state,
                adversarial_report,
                expected_commit_sha=expected_commit_sha,
            )
            reasons.extend(g11_adv_reasons)
            detail_parts.extend(g11_adv_details)
            art_shas = tuple(dict.fromkeys((*art_shas, adversarial_report.report_sha256)))

        # Integração real de G11 com BenchmarkK1K24Report (K1–K24)
        if gid is GateId.G11 and benchmark_report is not None:
            effective_state, g11_bench_reasons, g11_bench_details = _evaluate_g11_benchmark_report(
                effective_state,
                benchmark_report,
                expected_commit_sha=expected_commit_sha,
            )
            reasons.extend(g11_bench_reasons)
            detail_parts.extend(g11_bench_details)
            art_shas = tuple(dict.fromkeys((*art_shas, benchmark_report.report_sha256)))

        # Regra das 4 plataformas obrigatórias e bloqueio NFS/SMB em G9
        if gid is GateId.G9:
            reasons.extend(g9_plat_reasons)
            all_4_passed = all(
                g9_matrix[p] is ChecklistItemState.TESTED_PASS for p in REQUIRED_G9_PLATFORMS
            )
            any_passed = any(
                g9_matrix[p] is ChecklistItemState.TESTED_PASS for p in REQUIRED_G9_PLATFORMS
            )
            merged_shas = tuple(dict.fromkeys((*art_shas, *g9_plat_shas)))
            art_shas = merged_shas

            if g9_plat_fail or effective_state is ChecklistItemState.TESTED_FAIL:
                effective_state = ChecklistItemState.TESTED_FAIL
            elif g9_plat_block or effective_state is ChecklistItemState.BLOCKED:
                effective_state = ChecklistItemState.BLOCKED
            elif all_4_passed:
                effective_state = ChecklistItemState.TESTED_PASS
                detail_parts.append(
                    "Todas as 4 plataformas obrigatórias (linux_ext4, linux_xfs, macos_apfs, windows_ntfs) em TESTED_PASS."
                )
            elif any_passed:
                effective_state = ChecklistItemState.PARTIAL
                detail_parts.append(
                    "Matriz G9 parcial: nem todas as 4 plataformas obrigatórias atingiram TESTED_PASS."
                )
            elif effective_state is ChecklistItemState.TESTED_PASS:
                # Nunca permite G9=TESTED_PASS sem evidência explícita das 4 plataformas
                effective_state = ChecklistItemState.BLOCKED
                reasons.append("G9_REQUIRES_ALL_FOUR_PLATFORMS_TESTED_PASS")

        dedup_reasons = tuple(dict.fromkeys(reasons))
        all_blocking_reasons.extend(dedup_reasons)
        gate_verdicts[gid] = GateVerdict(
            gate_id=gid,
            checklist_id=desc.checklist_id,
            state=effective_state,
            evidence_ids=ev_ids,
            artifact_sha256s=art_shas,
            blocking_reasons=dedup_reasons,
            details=" ".join(detail_parts) if detail_parts else desc.description,
        )

    # 4. Avaliação fail-closed de G12 (exige G0–G11 em TESTED_PASS + aprovação independente)
    g12_desc = GATE_CATALOG[GateId.G12]
    g12_base_state, g12_ev_ids, g12_shas, g12_reasons = _aggregate_gate_evidence(
        GateId.G12,
        evidence_by_gate[GateId.G12],
        expected_commit_sha=expected_commit_sha,
    )
    non_passing_prereqs = [
        gid
        for gid in PREREQUISITE_GATE_IDS
        if gate_verdicts[gid].state is not ChecklistItemState.TESTED_PASS
    ]
    if non_passing_prereqs:
        g12_reasons.append(
            "G12_BLOCKED_PREREQUISITE_NOT_TESTED_PASS:"
            + ",".join(gid.value for gid in non_passing_prereqs)
        )

    approval_reasons = _validate_g12_approval(
        g12_approval,
        trust_store=trust_store,
        expected_commit_sha=expected_commit_sha,
    )
    g12_reasons.extend(approval_reasons)

    g12_has_evidence_fail = g12_base_state is ChecklistItemState.TESTED_FAIL
    g12_has_evidence_block = g12_base_state is ChecklistItemState.BLOCKED
    g12_can_homologate = (
        not non_passing_prereqs
        and not approval_reasons
        and not g12_has_evidence_fail
        and not g12_has_evidence_block
    )

    if g12_has_evidence_fail:
        g12_state = ChecklistItemState.TESTED_FAIL
    elif g12_can_homologate:
        g12_state = ChecklistItemState.HOMOLOGATED
    else:
        g12_state = ChecklistItemState.BLOCKED

    g12_merged_shas = list(g12_shas)
    if g12_approval is not None and _is_valid_hex64(g12_approval.artifact_sha256):
        g12_merged_shas.append(g12_approval.artifact_sha256)

    g12_dedup_reasons = tuple(dict.fromkeys(g12_reasons))
    all_blocking_reasons.extend(g12_dedup_reasons)
    gate_verdicts[GateId.G12] = GateVerdict(
        gate_id=GateId.G12,
        checklist_id=g12_desc.checklist_id,
        state=g12_state,
        evidence_ids=g12_ev_ids,
        artifact_sha256s=tuple(dict.fromkeys(g12_merged_shas)),
        blocking_reasons=g12_dedup_reasons,
        details=(
            "Homologação com escopo aprovada por revisor independente (AGI=NOT_DEMONSTRATED)."
            if g12_state is ChecklistItemState.HOMOLOGATED
            else "Gate G12 bloqueado fail-closed até G0–G11 em TESTED_PASS e aprovação independente válida."
        ),
    )

    # 5. Derivação estrita de prontidão e cobertura de checklists A–M / manifesto M1–M24
    g12_homologated = g12_state is ChecklistItemState.HOMOLOGATED
    frozen_allowed = (
        g12_homologated and g12_approval is not None and g12_approval.approved_for_freeze
    )

    any_prereq_failed_or_blocked = any(
        gate_verdicts[gid].state in {ChecklistItemState.TESTED_FAIL, ChecklistItemState.BLOCKED}
        for gid in PREREQUISITE_GATE_IDS
    )
    g0_g1_ready = all(
        gate_verdicts[gid].state
        in {
            ChecklistItemState.IMPLEMENTED,
            ChecklistItemState.STATIC_VERIFIED,
            ChecklistItemState.TESTED_PASS,
        }
        for gid in (GateId.G0, GateId.G1)
    )

    if frozen_allowed:
        readiness = ReleaseReadinessStatus.FROZEN
    elif g12_homologated:
        readiness = ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
    elif not non_passing_prereqs:
        readiness = ReleaseReadinessStatus.INTEGRATION_TESTS_PASSED
    elif not any_prereq_failed_or_blocked and g0_g1_ready:
        readiness = ReleaseReadinessStatus.READY_FOR_INTEGRATION_TESTING
    else:
        readiness = ReleaseReadinessStatus.BLOCKED_INCOMPLETE_GATES

    checklist_states: dict[ChecklistId, ChecklistItemState] = {
        GATE_CATALOG[gid].checklist_id: gate_verdicts[gid].state for gid in ALL_GATE_IDS
    }
    manifest_coverage: dict[str, ChecklistItemState] = {
        mid: gate_verdicts[desc.gate_id].state for mid, desc in MANIFEST_CATALOG.items()
    }

    return HomologationMatrixReport(
        gates=gate_verdicts,
        readiness_status=readiness,
        g12_homologated=g12_homologated,
        frozen_allowed=frozen_allowed,
        g9_platform_matrix=g9_matrix,
        network_fs_status=network_fs_status,
        blocking_reasons=tuple(dict.fromkeys(all_blocking_reasons)),
        anti_rollback_verdict=resolved_ar.to_dict() if resolved_ar is not None else None,
        platform_lock_matrix=dict(sorted(resolved_lock[1].items()))
        if resolved_lock is not None
        else None,
        adversarial_coverage=adversarial_report.to_dict()
        if adversarial_report is not None
        else None,
        benchmark_k1_k24=benchmark_report.to_dict() if benchmark_report is not None else None,
        manifest_verification=manifest_verification.to_dict()
        if manifest_verification is not None
        else None,
        agi_status=AGI_STATUS_NOT_DEMONSTRATED,
        checklist_states=checklist_states,
        manifest_coverage=manifest_coverage,
    )


def inspect_ledger_v0616_baseline(
    work_dir: str,
    *,
    commit_sha: str,
    verifier_id: str = "ledger-v0616-baseline-inspector",
) -> HomologationMatrixReport:
    """Inspeciona o baseline real de ``ledger_v0616`` em disco (sem mocks).

    Executa ``evaluate_platform_lock_matrix()`` e consulta ``NCA001LedgerAdapter``
    reais em modo local de baseline, mantendo ``G12`` e ``FROZEN`` bloqueados e
    ``agi_status == "NOT_DEMONSTRATED"``.
    """
    if not _is_valid_commit_sha(commit_sha):
        raise IntegrityError(f"INVALID_BASELINE_COMMIT_SHA ({commit_sha!r})")
    if not _is_nonempty_str(verifier_id):
        raise IntegrityError("INVALID_BASELINE_VERIFIER_ID")

    abs_work_dir = os.path.abspath(work_dir)
    os.makedirs(abs_work_dir, exist_ok=True)

    signers = {
        "anchor": PrincipalSigner.generate("baseline-anchor", "anchor_authority"),
        "approver": PrincipalSigner.generate("baseline-approver", "recovery_approver"),
        "observer": PrincipalSigner.generate("baseline-observer", "observer"),
        "adjudicator": PrincipalSigner.generate("baseline-adjudicator", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("baseline-m4-gate", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("baseline-orchestrator", "orchestrator"),
        "operator": PrincipalSigner.generate("baseline-operator", "operator"),
    }
    trust_store = AuthorityTrustStore()
    for signer in signers.values():
        trust_store.register_principal(
            principal_id=signer.principal_id,
            public_key_hex=signer.public_key_hex(),
            roles=[signer.role],
            active=True,
        )

    adapter = NCA001LedgerAdapter(
        workspace_dir=os.path.join(abs_work_dir, "nca001_baseline"),
        signers=signers,
        trust_store=trust_store,
        deployment_profile=ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    )
    lock_work_dir = os.path.join(abs_work_dir, "platform_lock_baseline")
    lock_result = evaluate_platform_lock_matrix(lock_work_dir)

    g0_digest = sha256_json(
        {
            "schema": HOMOLOGATION_SCHEMA,
            "policy_version": POLICY_VERSION,
            "commit_sha": commit_sha,
        }
    )
    g3_digest = sha256_json(lock_result[1])

    baseline_evidence: list[EvidenceRecord] = [
        EvidenceRecord(
            evidence_id="baseline-g0-contracts",
            gate_id=GateId.G0,
            claimed_state=ChecklistItemState.STATIC_VERIFIED,
            artifact_sha256=g0_digest,
            artifact_path="cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/contracts.py",
            commit_sha=commit_sha,
            verifier_id=verifier_id,
            command="inspect_ledger_v0616_baseline",
            summary="Contratos e disciplina epistêmica verificados estaticamente no baseline main.",
            checklist_id=ChecklistId.A,
            manifest_ids=("M1", "M2"),
        ),
        EvidenceRecord(
            evidence_id="baseline-g1-ledger",
            gate_id=GateId.G1,
            claimed_state=ChecklistItemState.IMPLEMENTED,
            artifact_sha256=g0_digest,
            artifact_path="cognition/arkhe-runtime/arkhe_runtime/ledger_v0616/ledger_v0616.py",
            commit_sha=commit_sha,
            verifier_id=verifier_id,
            command="inspect_ledger_v0616_baseline",
            summary="LedgerV0616 presente em main; requer execução completa da suíte para TESTED_PASS.",
            checklist_id=ChecklistId.B,
            manifest_ids=("M3", "M4"),
        ),
        EvidenceRecord(
            evidence_id="baseline-g3-lock-probe",
            gate_id=GateId.G3,
            claimed_state=(
                ChecklistItemState.TESTED_PASS
                if lock_result[0] is NCA001GateStatus.PASS
                else ChecklistItemState.PARTIAL
            ),
            artifact_sha256=g3_digest,
            artifact_path=lock_work_dir,
            commit_sha=commit_sha,
            verifier_id=verifier_id,
            command="evaluate_platform_lock_matrix",
            summary=lock_result[2],
            checklist_id=ChecklistId.D,
            manifest_ids=("M7", "M8"),
        ),
    ]

    return evaluate_homologation_matrix(
        baseline_evidence,
        nca001_adapter=adapter,
        platform_lock_result=lock_result,
    )


# ---------------------------------------------------------------------------
# Carregadores fail-closed e CLI reproduzível de consolidação da matriz
# ---------------------------------------------------------------------------

_O_BIN: int = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)


def _assert_no_symlink_artifact_path(abs_path: str, *, label: str) -> str:
    """Valida caminho absoluto sem symlinks no alvo ou em ancestrais (CWE-59)."""
    try:
        return assert_safe_path_no_symlinks(abs_path, label=label)
    except IntegrityError as exc:
        if "SYMLINK" in str(exc) and HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED not in str(exc):
            raise IntegrityError(
                f"{HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED} ({label}: {abs_path!r}): {exc}"
            ) from exc
        raise


def _read_strict_json_object(
    path: str,
    *,
    max_bytes: int = HOMOLOGATION_ARTIFACT_MAX_BYTES,
) -> dict[str, Any]:
    """Lê um objeto JSON estrito de artefato local sob contrato fail-closed.

    Contrato de segurança, complexidade e erros esperados (``IntegrityError``):
      - ``INVALID_PATH_STRING``: caminho ausente, vazio ou contendo byte NUL.
      - ``SYMLINK_COMPONENT_REJECTED`` (``HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED``):
        alvo ou qualquer diretório ancestral é symlink (CWE-59, verificado via
        ``assert_safe_path_no_symlinks()`` e abertura com ``os.O_NOFOLLOW`` / ``ELOOP``).
      - ``HOMOLOGATION_ARTIFACT_FILE_NOT_FOUND``: arquivo inexistente.
      - ``HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE``: descritor aberto não é arquivo
        regular (``not stat.S_ISREG(st.st_mode)`` — ex.: diretório, FIFO ou dispositivo).
      - ``JSON_DOS_LIMIT_EXCEEDED: HOMOLOGATION_ARTIFACT_TOO_LARGE`` /
        ``HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES``: tamanho do arquivo (``fstat``)
        ou bytes lidos (leitura limitada em blocos a ``max_bytes + 1`` bytes,
        memória ``O(min(file_size, max_bytes))``) excedem ``max_bytes``
        (padrão ``DEFAULT_MAX_JSON_BYTES`` = 1 MiB) ou ``max_bytes`` é inválido
        (``INVALID_JSON_MAX_BYTES``).
      - ``HOMOLOGATION_ARTIFACT_MUST_BE_JSON_OBJECT``: JSON válido cuja raiz não é ``dict``.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        raise IntegrityError("INVALID_PATH_STRING (homologation_artifact)")
    if not is_pos_int(max_bytes):
        raise IntegrityError(f"{JSON_DOS_LIMIT_EXCEEDED}: INVALID_JSON_MAX_BYTES ({max_bytes!r})")

    norm_path = _assert_no_symlink_artifact_path(
        os.path.abspath(path),
        label="homologation_artifact",
    )

    open_flags = os.O_RDONLY | _O_BIN | _O_NOFOLLOW | _O_NONBLOCK
    try:
        fd = os.open(norm_path, open_flags)
    except FileNotFoundError as exc:
        raise IntegrityError(f"HOMOLOGATION_ARTIFACT_FILE_NOT_FOUND ({norm_path!r})") from exc
    except IsADirectoryError as exc:
        raise IntegrityError(f"{HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE} ({norm_path!r})") from exc
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise IntegrityError(
                f"{HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED} (homologation_artifact: {norm_path})"
            ) from exc
        if exc.errno == errno.ENOENT:
            raise IntegrityError(f"HOMOLOGATION_ARTIFACT_FILE_NOT_FOUND ({norm_path!r})") from exc
        if exc.errno == errno.EISDIR:
            raise IntegrityError(
                f"{HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE} ({norm_path!r})"
            ) from exc
        raise

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise IntegrityError(f"{HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE} ({norm_path!r})")
        if st.st_size > max_bytes:
            raise IntegrityError(
                f"{JSON_DOS_LIMIT_EXCEEDED}: {HOMOLOGATION_ARTIFACT_TOO_LARGE} "
                f"({HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES}: {st.st_size} > {max_bytes}; "
                f"path={norm_path!r})"
            )
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(fd)

    if len(raw_bytes) > max_bytes:
        raise IntegrityError(
            f"{JSON_DOS_LIMIT_EXCEEDED}: {HOMOLOGATION_ARTIFACT_TOO_LARGE} "
            f"({HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES}: {len(raw_bytes)} > {max_bytes}; "
            f"path={norm_path!r})"
        )
    try:
        raw_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise IntegrityError(f"INVALID_JSON_UTF8 ({norm_path!r})") from exc

    parsed = strict_json_loads(raw_text, max_bytes=max_bytes)
    if not isinstance(parsed, dict):
        raise IntegrityError(f"HOMOLOGATION_ARTIFACT_MUST_BE_JSON_OBJECT ({norm_path!r})")
    return parsed


def _load_adversarial_coverage_report_dict(data: object) -> AdversarialCoverageReport:
    if not isinstance(data, Mapping):
        raise IntegrityError("ADVERSARIAL_COVERAGE_REPORT_MUST_BE_DICT")
    if "commit_sha" in data and data["commit_sha"] is not None:
        raw_commit_sha = data["commit_sha"]
        if not _is_valid_commit_sha(raw_commit_sha):
            raise IntegrityError(f"INVALID_ADVERSARIAL_COMMIT_SHA ({raw_commit_sha!r})")
    return AdversarialCoverageReport.from_dict(data)


def _resolve_artifact_file(path_or_dir: str, expected_schema: str) -> str:
    """Resolve arquivo de artefato por caminho direto ou varredura única de diretório.

    Contrato de segurança e complexidade:
      - Rejeita symlinks no caminho informado, em diretórios ancestrais e em
        entradas do diretório (``HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED``).
      - Ao varrer um diretório em ``O(F)`` arquivos JSON ordenados, exige
        unicidade por ``expected_schema``: múltiplos arquivos com o mesmo
        schema falham fechado com ``HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA``
        (eliminando shadowing silencioso por ordem lexicográfica).
    """
    abs_target = _assert_no_symlink_artifact_path(
        os.path.abspath(path_or_dir), label="artifact_target"
    )
    if os.path.isfile(abs_target):
        return abs_target
    if not os.path.isdir(abs_target):
        raise IntegrityError(f"HOMOLOGATION_ARTIFACT_PATH_NOT_FOUND ({abs_target!r})")
    matches: list[str] = []
    for entry in sorted(os.listdir(abs_target)):
        if not entry.endswith(".json"):
            continue
        candidate = os.path.join(abs_target, entry)
        if os.path.islink(candidate):
            raise IntegrityError(f"{HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED} ({candidate!r})")
        if not os.path.isfile(candidate):
            continue
        doc = _read_strict_json_object(candidate)
        if doc.get("schema") == expected_schema:
            matches.append(candidate)
    if len(matches) > 1:
        raise IntegrityError(
            f"{HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA} "
            f"(dir={abs_target!r}, schema={expected_schema!r}, files={matches!r})"
        )
    if len(matches) == 1:
        return matches[0]
    raise IntegrityError(
        f"HOMOLOGATION_ARTIFACT_SCHEMA_NOT_FOUND (dir={abs_target!r}, schema={expected_schema!r})"
    )


def _adversarial_report_to_g11_evidence(
    report: AdversarialCoverageReport,
    *,
    commit_sha: str,
    verifier_id: str,
    artifact_path: str,
) -> EvidenceRecord:
    if report.failed_ids or report.tested_fail_count > 0:
        claimed = ChecklistItemState.TESTED_FAIL
    elif report.blocked_ids or report.blocked_count > 0:
        claimed = ChecklistItemState.BLOCKED
    elif report.tested_pass_count == ADVERSARIAL_CATALOG_TOTAL_CASES and not report.not_started_ids:
        claimed = ChecklistItemState.TESTED_PASS
    elif report.tested_pass_count > 0:
        claimed = ChecklistItemState.PARTIAL
    else:
        claimed = ChecklistItemState.NOT_STARTED

    return EvidenceRecord(
        evidence_id="ev-g11-adversarial-coverage",
        gate_id=GateId.G11,
        claimed_state=claimed,
        artifact_sha256=report.report_sha256,
        artifact_path=artifact_path,
        commit_sha=commit_sha,
        verifier_id=verifier_id,
        command="homologation.main",
        summary=(
            f"Cobertura adversarial consolidada: "
            f"{report.tested_pass_count}/{ADVERSARIAL_CATALOG_TOTAL_CASES} em TESTED_PASS."
        ),
        checklist_id=ChecklistId.L,
        manifest_ids=("M22",),
    )


def _require_cli_commit_sha_match(
    *,
    artifact_kind: str,
    artifact_commit_sha: str | None,
    expected_commit_sha: str,
    artifact_path: str,
) -> None:
    if artifact_commit_sha is None:
        raise IntegrityError(
            f"{HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH} "
            f"(artifact={artifact_kind}, expected={expected_commit_sha!r}, "
            f"got=None, reason={G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE}, "
            f"path={artifact_path!r})"
        )
    if artifact_commit_sha != expected_commit_sha:
        raise IntegrityError(
            f"{HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH} "
            f"(artifact={artifact_kind}, expected={expected_commit_sha!r}, "
            f"got={artifact_commit_sha!r}, path={artifact_path!r})"
        )


def _require_cli_adversarial_commit_sha_match(
    *,
    doc: Mapping[str, Any],
    expected_commit_sha: str,
    artifact_path: str,
) -> None:
    raw_commit_sha = doc.get("commit_sha")
    if not isinstance(raw_commit_sha, str) or not _is_valid_commit_sha(raw_commit_sha):
        raise IntegrityError(
            f"{HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING} / "
            f"{HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH} "
            f"(artifact=adversarial_coverage, expected={expected_commit_sha!r}, "
            f"got={raw_commit_sha!r}, reason={G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE}, "
            f"path={artifact_path!r})"
        )
    _require_cli_commit_sha_match(
        artifact_kind="adversarial_coverage",
        artifact_commit_sha=raw_commit_sha,
        expected_commit_sha=expected_commit_sha,
        artifact_path=artifact_path,
    )


def _load_cli_g9_trust_store(paths: Sequence[str]) -> AuthorityTrustStore:
    """Carrega fail-closed um ou mais arquivos JSON de trust store restritos a G9 (papel ``m4_gate``).

    Disciplina epistêmica: chaves carregadas via ``--trust-store`` na CLI autenticam
    exclusivamente evidência de coleta de plataforma em ``G9``, sendo proibidas de
    conceder papéis capazes de aprovar ``G12`` ou ancoragem/testemunha externa (``G2``/``G10``).
    """
    if not paths:
        raise IntegrityError(f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} (nenhum caminho informado)")

    store = AuthorityTrustStore()
    registered_count = 0

    for raw_path in paths:
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise IntegrityError(
                f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} (caminho inválido: {raw_path!r})"
            )
        ts_path = _assert_no_symlink_artifact_path(os.path.abspath(raw_path), label="trust_store")
        doc = _read_strict_json_object(ts_path)
        schema = doc.get("schema")
        if schema != TRUST_STORE_SCHEMA:
            raise IntegrityError(
                f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                f"(schema={schema!r}, expected={TRUST_STORE_SCHEMA!r}, path={ts_path!r})"
            )
        principals = doc.get("principals")
        if not isinstance(principals, dict) or not principals:
            raise IntegrityError(
                f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                f"(principals ausente ou vazio, path={ts_path!r})"
            )
        for principal_id, rec in sorted(principals.items()):
            if not isinstance(principal_id, str) or not isinstance(rec, dict):
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                    f"(entrada de principal malformada: {principal_id!r}, path={ts_path!r})"
                )
            declared_pid = rec.get("principal_id")
            if declared_pid is not None and declared_pid != principal_id:
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                    f"(principal_id divergente: key={principal_id!r}, "
                    f"field={declared_pid!r}, path={ts_path!r})"
                )
            raw_roles = rec.get("roles")
            if (
                not isinstance(raw_roles, list)
                or not raw_roles
                or any(not isinstance(role, str) for role in raw_roles)
            ):
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                    f"(roles inválidos para {principal_id!r}: {raw_roles!r}, path={ts_path!r})"
                )
            role_set = frozenset(raw_roles)
            if role_set != HOMOLOGATION_CLI_ALLOWED_G9_ROLES:
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_SCOPE_VIOLATION} "
                    f"(principal_id={principal_id!r}, roles={sorted(role_set)!r}, "
                    f"allowed={sorted(HOMOLOGATION_CLI_ALLOWED_G9_ROLES)!r}, path={ts_path!r})"
                )
            active = rec.get("active", True)
            if not isinstance(active, bool) or not active:
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                    f"(principal inativo não aceito para G9: {principal_id!r}, path={ts_path!r})"
                )
            if rec.get("revoked_at_anchor_seq") is not None:
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                    f"(principal revogado não aceito para G9: {principal_id!r}, path={ts_path!r})"
                )
            public_key_hex = rec.get("public_key_hex")
            if not isinstance(public_key_hex, str):
                raise IntegrityError(
                    f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} "
                    f"(public_key_hex ausente ou inválido para {principal_id!r}, path={ts_path!r})"
                )
            store.register_principal(
                principal_id=principal_id,
                public_key_hex=public_key_hex,
                roles=sorted(role_set),
                active=True,
            )
            registered_count += 1

    if registered_count == 0:
        raise IntegrityError(
            f"{HOMOLOGATION_CLI_TRUST_STORE_INVALID} (nenhum principal registrado)"
        )
    return store


def main(argv: Sequence[str] | None = None) -> int:
    """CLI reproduzível para consolidar artefatos locais na matriz ``G0–G12``.

    Consolida ``adversarial_coverage``, ``benchmarks_k1_k24``, ``platform_j1_j12`` e
    ``MANIFEST.sha256`` em ``homologation_matrix_report.json`` + ``MANIFEST.sha256``
    (com verificação bijetiva imediata), mantendo ``G12=BLOCKED`` e
    ``agi_status == "NOT_DEMONSTRATED"`` sem aprovação independente.
    """
    parser = argparse.ArgumentParser(
        description=(
            "Consolidador CLI reproduzível da matriz de homologação G0–G12 "
            "(LedgerV0616 / v0.6.17; G12=BLOCKED sem aprovação independente; "
            "AGI=NOT_DEMONSTRATED)."
        )
    )
    parser.add_argument(
        "--commit-sha",
        required=True,
        help="Hash SHA do commit git alvo (7–64 caracteres hexadecimais).",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Diretório de saída para homologation_matrix_report.json e MANIFEST.sha256.",
    )
    parser.add_argument(
        "--verifier-id",
        default="arkhe-cli-homologation-matrix",
        help="Identificador do verificador responsável pela consolidação.",
    )
    parser.add_argument(
        "--artifacts-dir",
        action="append",
        default=None,
        help=(
            "Diretório contendo artefatos locais (adversarial_coverage, benchmarks_k1_k24, "
            "platform_j1_j12 e/ou MANIFEST.sha256). Pode ser repetido."
        ),
    )
    parser.add_argument(
        "--adversarial-coverage",
        default=None,
        help="Arquivo JSON ou diretório contendo AdversarialCoverageReport.",
    )
    parser.add_argument(
        "--benchmarks-k1-k24",
        default=None,
        help="Arquivo JSON ou diretório contendo BenchmarkK1K24Report.",
    )
    parser.add_argument(
        "--platform-j1-j12",
        action="append",
        default=None,
        help="Arquivo JSON ou diretório contendo PlatformNativeProbeResult. Pode ser repetido.",
    )
    parser.add_argument(
        "--manifest-dir",
        default=None,
        help="Diretório contendo MANIFEST.sha256 de entrada para verificação bijetiva em G8.",
    )
    parser.add_argument(
        "--trust-store",
        action="append",
        default=None,
        help=(
            "Arquivo JSON de chaves públicas Ed25519 (schema aaca-trust-store-v0.6.16, "
            "restrito ao papel m4_gate para atestações de plataforma G9). Pode ser repetido."
        ),
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if not _is_valid_commit_sha(args.commit_sha):
        raise IntegrityError(f"INVALID_CLI_COMMIT_SHA ({args.commit_sha!r})")
    if not _is_nonempty_str(args.verifier_id):
        raise IntegrityError("INVALID_CLI_VERIFIER_ID")

    g9_trust_store: AuthorityTrustStore | None = (
        _load_cli_g9_trust_store(args.trust_store) if args.trust_store else None
    )

    adversarial_report: AdversarialCoverageReport | None = None
    adversarial_path: str | None = None
    benchmark_report: BenchmarkK1K24Report | None = None
    benchmark_path: str | None = None
    platform_probes: list[PlatformNativeProbeResult] = []
    seen_probe_shas: set[str] = set()
    manifest_verification: V0617ManifestVerificationResult | None = None
    manifest_source_dir: str | None = None

    # 1. Ingestão de diretórios de artefatos (--artifacts-dir) com verificação bijetiva de MANIFEST.sha256
    for raw_dir in args.artifacts_dir or ():
        art_dir = _assert_no_symlink_artifact_path(os.path.abspath(raw_dir), label="artifacts_dir")
        if not os.path.isdir(art_dir):
            raise IntegrityError(f"HOMOLOGATION_ARTIFACTS_DIR_NOT_FOUND ({art_dir!r})")
        mf_candidate = os.path.join(art_dir, "MANIFEST.sha256")
        if os.path.islink(mf_candidate):
            raise IntegrityError(f"{HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED} ({mf_candidate!r})")
        if os.path.isfile(mf_candidate):
            mf_res = verify_v0617_sha256_manifest(art_dir)
            if manifest_verification is None:
                manifest_verification = mf_res
                manifest_source_dir = art_dir
        for entry in sorted(os.listdir(art_dir)):
            full_path = os.path.join(art_dir, entry)
            if os.path.islink(full_path):
                raise IntegrityError(f"{HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED} ({full_path!r})")
            if not entry.endswith(".json"):
                continue
            if not os.path.isfile(full_path):
                continue
            doc = _read_strict_json_object(full_path)
            schema = doc.get("schema")
            if schema == ADVERSARIAL_CATALOG_SCHEMA:
                if adversarial_report is not None:
                    raise IntegrityError(
                        f"{HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA} "
                        f"(schema={ADVERSARIAL_CATALOG_SCHEMA!r}, "
                        f"existing={adversarial_path!r}, duplicate={full_path!r})"
                    )
                adversarial_report = _load_adversarial_coverage_report_dict(doc)
                _require_cli_adversarial_commit_sha_match(
                    doc=doc,
                    expected_commit_sha=args.commit_sha,
                    artifact_path=full_path,
                )
                adversarial_path = full_path
            elif schema == BENCHMARK_K1_K24_SCHEMA:
                if benchmark_report is not None:
                    raise IntegrityError(
                        f"{HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA} "
                        f"(schema={BENCHMARK_K1_K24_SCHEMA!r}, "
                        f"existing={benchmark_path!r}, duplicate={full_path!r})"
                    )
                benchmark_report = BenchmarkK1K24Report.from_dict(doc)
                _require_cli_commit_sha_match(
                    artifact_kind="benchmark_k1_k24",
                    artifact_commit_sha=benchmark_report.commit_sha,
                    expected_commit_sha=args.commit_sha,
                    artifact_path=full_path,
                )
                benchmark_path = full_path
            elif schema == PLATFORM_NATIVE_PROBE_SCHEMA:
                probe = PlatformNativeProbeResult.from_dict(doc)
                _require_cli_commit_sha_match(
                    artifact_kind="platform_j1_j12",
                    artifact_commit_sha=probe.commit_sha,
                    expected_commit_sha=args.commit_sha,
                    artifact_path=full_path,
                )
                if probe.probe_sha256 not in seen_probe_shas:
                    seen_probe_shas.add(probe.probe_sha256)
                    platform_probes.append(probe)

    # 2. Ingestão explícita por flag (sobrescreve ou complementa --artifacts-dir)
    if args.manifest_dir is not None:
        mf_dir = _assert_no_symlink_artifact_path(
            os.path.abspath(args.manifest_dir), label="manifest_dir"
        )
        manifest_verification = verify_v0617_sha256_manifest(mf_dir)
        manifest_source_dir = mf_dir

    if args.adversarial_coverage is not None:
        adv_file = _resolve_artifact_file(args.adversarial_coverage, ADVERSARIAL_CATALOG_SCHEMA)
        adv_doc = _read_strict_json_object(adv_file)
        adversarial_report = _load_adversarial_coverage_report_dict(adv_doc)
        _require_cli_adversarial_commit_sha_match(
            doc=adv_doc,
            expected_commit_sha=args.commit_sha,
            artifact_path=adv_file,
        )
        adversarial_path = adv_file

    if args.benchmarks_k1_k24 is not None:
        bench_file = _resolve_artifact_file(args.benchmarks_k1_k24, BENCHMARK_K1_K24_SCHEMA)
        benchmark_report = BenchmarkK1K24Report.from_dict(_read_strict_json_object(bench_file))
        _require_cli_commit_sha_match(
            artifact_kind="benchmark_k1_k24",
            artifact_commit_sha=benchmark_report.commit_sha,
            expected_commit_sha=args.commit_sha,
            artifact_path=bench_file,
        )
        benchmark_path = bench_file

    for raw_probe in args.platform_j1_j12 or ():
        probe_file = _resolve_artifact_file(raw_probe, PLATFORM_NATIVE_PROBE_SCHEMA)
        probe = PlatformNativeProbeResult.from_dict(_read_strict_json_object(probe_file))
        _require_cli_commit_sha_match(
            artifact_kind="platform_j1_j12",
            artifact_commit_sha=probe.commit_sha,
            expected_commit_sha=args.commit_sha,
            artifact_path=probe_file,
        )
        if probe.probe_sha256 not in seen_probe_shas:
            seen_probe_shas.add(probe.probe_sha256)
            platform_probes.append(probe)

    # 3. Construção de EvidenceRecords reais a partir dos artefatos consolidados
    evidence: list[EvidenceRecord] = []
    if manifest_verification is not None and manifest_source_dir is not None:
        mf_file = os.path.join(manifest_source_dir, "MANIFEST.sha256")
        mf_ok = (
            bool(manifest_verification.verified_files)
            and not manifest_verification.unmanifested_files
            and not manifest_verification.warnings
        )
        evidence.append(
            EvidenceRecord(
                evidence_id="ev-g8-manifest-sha256",
                gate_id=GateId.G8,
                claimed_state=(
                    ChecklistItemState.TESTED_PASS if mf_ok else ChecklistItemState.BLOCKED
                ),
                artifact_sha256=sha256_file(mf_file),
                artifact_path=mf_file,
                commit_sha=args.commit_sha,
                verifier_id=args.verifier_id,
                command="verify_v0617_sha256_manifest",
                summary=(
                    f"MANIFEST.sha256 verificado bijetivamente "
                    f"({len(manifest_verification.verified_files)} arquivo(s))."
                ),
                checklist_id=ChecklistId.I,
                manifest_ids=("M18",),
            )
        )

    if adversarial_report is not None and adversarial_path is not None:
        if adversarial_report.commit_sha is None:
            raise IntegrityError(
                f"{HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH} "
                f"(artifact=adversarial_coverage, expected={args.commit_sha!r}, "
                f"got=None, reason={G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE}, "
                f"path={adversarial_path!r})"
            )
        evidence.append(
            _adversarial_report_to_g11_evidence(
                adversarial_report,
                commit_sha=adversarial_report.commit_sha,
                verifier_id=args.verifier_id,
                artifact_path=adversarial_path,
            )
        )

    if benchmark_report is not None and benchmark_path is not None:
        evidence.append(
            benchmark_report.to_g11_evidence_record(
                artifact_path=benchmark_path,
                command="homologation.main",
            )
        )

    # 4. Avaliação determinística mantendo G12=BLOCKED (g12_approval=None) e AGI=NOT_DEMONSTRATED
    matrix_report = evaluate_homologation_matrix(
        evidence,
        g12_approval=None,
        trust_store=g9_trust_store,
        expected_commit_sha=args.commit_sha,
        adversarial_report=adversarial_report,
        manifest_verification=manifest_verification,
        benchmark_report=benchmark_report,
        platform_probes=tuple(platform_probes),
    )

    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)
    report_path = os.path.join(out_dir, "homologation_matrix_report.json")
    write_atomic_replace(report_path, canonical_bytes(matrix_report.to_dict()))
    write_v0617_sha256_manifest(out_dir)
    verify_v0617_sha256_manifest(out_dir)
    return 0


__all__ = [
    "AGI_STATUS_NOT_DEMONSTRATED",
    "ALL_CHECKLIST_IDS",
    "ALL_GATE_IDS",
    "BENCHMARK_K1_K24_CATEGORIES",
    "BENCHMARK_K1_K24_IDS",
    "BENCHMARK_K1_K24_SCHEMA",
    "BLOCKED_EPHEMERAL_G9_FS_PREFIXES",
    "BLOCKED_EPHEMERAL_G9_FS_TYPES",
    "BLOCKED_G9_FILESYSTEM_PREFIXES",
    "BLOCKED_G9_FILESYSTEM_TYPES",
    "BLOCKED_NETWORK_FS_PREFIXES",
    "BLOCKED_NETWORK_FS_TYPES",
    "BenchmarkCaseMetric",
    "BenchmarkK1K24Report",
    "CHECKLIST_CATALOG",
    "ChecklistDescriptor",
    "ChecklistId",
    "ChecklistItemState",
    "EvidenceRecord",
    "G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION",
    "G9_FILESYSTEM_TO_PLATFORM_ID",
    "G12_APPROVAL_SIGN_DOMAIN",
    "G12ApprovalRecord",
    "GATE_CATALOG",
    "GateDescriptor",
    "GateId",
    "GateVerdict",
    "HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA",
    "HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES",
    "HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED",
    "HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING",
    "HOMOLOGATION_CLI_ALLOWED_G9_ROLES",
    "HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH",
    "HOMOLOGATION_CLI_TRUST_STORE_INVALID",
    "HOMOLOGATION_CLI_TRUST_STORE_SCOPE_VIOLATION",
    "HOMOLOGATION_SCHEMA",
    "HomologationMatrixReport",
    "MANIFEST_CATALOG",
    "MANIFEST_ITEM_IDS",
    "ManifestItemDescriptor",
    "NETWORK_FS_SUPPORT_STATUS",
    "PLATFORM_J1_J12_IDS",
    "PLATFORM_NATIVE_PROBE_SCHEMA",
    "PREREQUISITE_GATE_IDS",
    "PlatformCheckJResult",
    "PlatformDurabilityEvidence",
    "PlatformNativeCollectorProtocol",
    "PlatformNativeProbeResult",
    "REQUIRED_CLOSING_EVIDENCE_FIELDS",
    "REQUIRED_G9_PLATFORMS",
    "ReleaseReadinessStatus",
    "SUPPORTED_G9_REAL_FILESYSTEMS",
    "TRUST_STORE_SCHEMA",
    "classify_g9_filesystem",
    "evaluate_homologation_matrix",
    "inspect_ledger_v0616_baseline",
    "is_allowed_negative_cli_fs_override",
    "sign_g12_approval",
    "validate_cli_fs_type_override",
    "verify_g12_approval",
]

if __name__ == "__main__":
    raise SystemExit(main())
