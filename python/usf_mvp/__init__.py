"""Universal Systems Foundry (USF) — MVP F5 (LAB-06 + LAB-11 + LAB-02).

Pacote autocontido que implementa os contratos canônicos (UCC, PC, EC, AC, EVC),
o núcleo de plataforma F1–F5 (`Declared != Authorized != Verified`), a tríade
alternativa de laboratórios reais (`LAB-06` Compiler, `LAB-11` CPU Emulator e
`LAB-02` Database com WAL/crash recovery) e a suíte adversarial 14/14.
"""

from usf_mvp.contracts import (
    CANONICAL_LABS,
    ArtifactContract,
    AuthorizationDecision,
    BuildRecord,
    ComponentDeclaration,
    ComponentLifecycleState,
    ComponentPolicy,
    ConnectionRecord,
    DependencySpec,
    DependencyType,
    ErrorCode,
    EvidenceContract,
    EvidenceStatus,
    ExecutionContract,
    ExecutionStatus,
    PortContract,
    ResourceQuota,
    UsfError,
    canonical_digest,
    canonical_json_bytes,
)

__all__ = [
    "CANONICAL_LABS",
    "ArtifactContract",
    "AuthorizationDecision",
    "BuildRecord",
    "ComponentDeclaration",
    "ComponentLifecycleState",
    "ComponentPolicy",
    "ConnectionRecord",
    "DependencySpec",
    "DependencyType",
    "ErrorCode",
    "EvidenceContract",
    "EvidenceStatus",
    "ExecutionContract",
    "ExecutionStatus",
    "PortContract",
    "ResourceQuota",
    "UsfError",
    "canonical_digest",
    "canonical_json_bytes",
]
