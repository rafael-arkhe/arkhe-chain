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

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from .contracts import (
    BLOCKED_NETWORK_FILESYSTEM_PREFIXES,
    BLOCKED_NETWORK_FILESYSTEM_TYPES,
    POLICY_VERSION,
    AuthorityTrustStoreProtocol,
    FsTypeDetector,
    IntegrityError,
    NCA001GateStatus,
    SignedPlatformAttestation,
)
from .nca001_adapter import NCA001AntiRollbackGateResult, NCA001LedgerAdapter

# ---------------------------------------------------------------------------
# Constantes de política, escopo epistêmico e requisitos de fechamento
# ---------------------------------------------------------------------------

HOMOLOGATION_SCHEMA = "aaca-ledger-homologation-matrix-v0.6.17"
AGI_STATUS_NOT_DEMONSTRATED = "NOT_DEMONSTRATED"
NETWORK_FS_SUPPORT_STATUS = "NOT_ESTABLISHED"

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,64}$")

REQUIRED_G9_PLATFORMS: tuple[str, ...] = (
    "linux_ext4",
    "linux_xfs",
    "macos_apfs",
    "windows_ntfs",
)

BLOCKED_NETWORK_FS_PREFIXES: tuple[str, ...] = (
    *BLOCKED_NETWORK_FILESYSTEM_PREFIXES,
    "smb",
    "cifs",
)

BLOCKED_NETWORK_FS_TYPES: frozenset[str] = BLOCKED_NETWORK_FILESYSTEM_TYPES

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

    def __post_init__(self) -> None:
        if not isinstance(self.platform_id, str) or not self.platform_id.strip():
            raise IntegrityError("PLATFORM_ID_REQUIRED")
        if not isinstance(self.state, ChecklistItemState):
            raise IntegrityError(f"INVALID_PLATFORM_STATE ({self.state!r})")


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

    def __post_init__(self) -> None:
        if not isinstance(self.approved_for_freeze, bool):
            raise IntegrityError("APPROVED_FOR_FREEZE_MUST_BE_BOOL")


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
        }


# ---------------------------------------------------------------------------
# Assinaturas públicas (stubs na etapa de contrato — Guardrail #3)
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
) -> HomologationMatrixReport:
    """Avalia deterministicamente a matriz de homologação ``G0–G12`` em tempo ``O(G + E)``.

    Rejeita evidência declarada sem ``artifact_sha256`` válido, bloqueia fechamento
    sem qualquer campo obrigatório, impõe ``NFS/SMB = NOT_ESTABLISHED``, exige as 4
    plataformas em ``G9``, bloqueia auto-aprovação em ``G12`` e preserva
    ``agi_status == "NOT_DEMONSTRATED"``.
    """
    raise NotImplementedError(
        "Contrato congelado no Commit 1; implementação entregue no Commit 2 (Guardrail #3)."
    )


def inspect_ledger_v0616_baseline(
    work_dir: str,
    *,
    commit_sha: str,
    verifier_id: str = "ledger-v0616-baseline-inspector",
) -> HomologationMatrixReport:
    """Inspeciona o baseline real de ``ledger_v0616`` em disco (sem mocks).

    Executa ``evaluate_platform_lock_matrix()`` e consulta ``NCA001LedgerAdapter``
    reais, mantendo ``G12`` e ``FROZEN`` bloqueados e ``agi_status == "NOT_DEMONSTRATED"``.
    """
    raise NotImplementedError(
        "Contrato congelado no Commit 1; implementação entregue no Commit 2 (Guardrail #3)."
    )


__all__ = [
    "AGI_STATUS_NOT_DEMONSTRATED",
    "ALL_CHECKLIST_IDS",
    "ALL_GATE_IDS",
    "BLOCKED_NETWORK_FS_PREFIXES",
    "BLOCKED_NETWORK_FS_TYPES",
    "CHECKLIST_CATALOG",
    "ChecklistDescriptor",
    "ChecklistId",
    "ChecklistItemState",
    "EvidenceRecord",
    "G12ApprovalRecord",
    "GATE_CATALOG",
    "GateDescriptor",
    "GateId",
    "GateVerdict",
    "HOMOLOGATION_SCHEMA",
    "HomologationMatrixReport",
    "MANIFEST_CATALOG",
    "MANIFEST_ITEM_IDS",
    "ManifestItemDescriptor",
    "NETWORK_FS_SUPPORT_STATUS",
    "PREREQUISITE_GATE_IDS",
    "PlatformDurabilityEvidence",
    "REQUIRED_CLOSING_EVIDENCE_FIELDS",
    "REQUIRED_G9_PLATFORMS",
    "ReleaseReadinessStatus",
    "evaluate_homologation_matrix",
    "inspect_ledger_v0616_baseline",
]
