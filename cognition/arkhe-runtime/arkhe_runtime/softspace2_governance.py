"""Verificador Fail-Closed do Módulo M7 (Governança & Evidência — `SS-I17`..`SS-I20`).

Integra-se à camada canônica de `experiment_contract.py` (Fase F1) e
`independent_assurance.py` (Fase F6), cobrindo as mitigações `TM-16`–`TM-20`:

- `SS-I17` (`TM-16`–`TM-17`): isolamento de memória recuperada contra injeção de
  prompt acoplado aos contratos de `TaintLevel` (`arkhe#797`, `arkhe-event-bus`)
  e `OutputPolicyProxy` (`arkhe#796`, `arkhe-prompt-detector`), sem duplicar
  classificadores heurísticos ou expressões regulares;
- `SS-I18` (`TM-18`–`TM-20`): validação de manifestos anti-adulteração no formato
  canônico `MANIFEST.sha256` (`scripts/source_manifest.py` / `ADR-021`) exigindo
  rótulo criptográfico explícito (`CLASSICAL_ED25519` vs `PQC_FIPS_204_ML_DSA` /
  `PQC_FIPS_205_SLH_DSA` de `arkhe-pqc-core`);
- `SS-I19` / `SS-I20`: máquina de estados estrita da escada de evidência
  (`SPECIFIED` -> `SOURCE_CHECKED` -> `IMPLEMENTED` -> `TESTED` -> `VERIFIED`
  -> `INDEPENDENTLY_REPRODUCED`) com rebaixamento automático para qualquer
  alegação que pule estágios ou careça de artefato reproduzível.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
)
from arkhe_runtime.independent_assurance import AssuranceGateStatus

SOFTSPACE2_M7_SCHEMA_VERSION = "arkhe.softspace2.m7-governance.v1"
M7_EVIDENCE_RECEIPT_DOMAIN = b"ARKHE:SOFTSPACE2:M7:EVIDENCE:v1\x00"
TAINT_LEVEL_FIELD = "taint_level"


class EvidenceState(str, Enum):
    """Escada canônica de 6 níveis ordenados de evidência (`SS-I19`, `SS-I20`)."""

    SPECIFIED = "SPECIFIED"
    SOURCE_CHECKED = "SOURCE_CHECKED"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    VERIFIED = "VERIFIED"
    INDEPENDENTLY_REPRODUCED = "INDEPENDENTLY_REPRODUCED"

    @property
    def rank(self) -> int:
        """Retorna a posição ordinal (0..5) do estágio na escada de evidência."""
        return EVIDENCE_LADDER.index(self)

    @property
    def next_state(self) -> EvidenceState | None:
        """Retorna o próximo estágio imediatamente permitido, ou `None` no topo."""
        idx = self.rank + 1
        return EVIDENCE_LADDER[idx] if idx < len(EVIDENCE_LADDER) else None

    @property
    def previous_state(self) -> EvidenceState | None:
        """Retorna o estágio imediatamente anterior, ou `None` na base."""
        idx = self.rank - 1
        return EVIDENCE_LADDER[idx] if idx >= 0 else None


EVIDENCE_LADDER: tuple[EvidenceState, ...] = (
    EvidenceState.SPECIFIED,
    EvidenceState.SOURCE_CHECKED,
    EvidenceState.IMPLEMENTED,
    EvidenceState.TESTED,
    EvidenceState.VERIFIED,
    EvidenceState.INDEPENDENTLY_REPRODUCED,
)


class CryptoSignatureLabel(str, Enum):
    """Rótulo criptográfico explícito exigido em manifestos (`SS-I18`, `TM-18..TM-20`)."""

    CLASSICAL_ED25519 = "CLASSICAL_ED25519"
    PQC_FIPS_204_ML_DSA = "PQC_FIPS_204_ML_DSA"
    PQC_FIPS_205_SLH_DSA = "PQC_FIPS_205_SLH_DSA"

    @property
    def is_pqc(self) -> bool:
        """Indica se o rótulo corresponde a assinatura pós-quântica de `arkhe-pqc-core`."""
        return self in (
            CryptoSignatureLabel.PQC_FIPS_204_ML_DSA,
            CryptoSignatureLabel.PQC_FIPS_205_SLH_DSA,
        )


class TaintLevel(str, Enum):
    """Espelho fiel do contrato `arkhe-event-bus::TaintLevel` (`arkhe#797`)."""

    TRUSTED = "trusted"
    EXTERNAL_UNTRUSTED = "external_untrusted"
    SANITIZED = "sanitized"

    def propagate_after_sanitization(self) -> TaintLevel:
        """Propaga o rótulo após sanitização sem promover conteúdo externo a `TRUSTED`."""
        if self is TaintLevel.TRUSTED:
            return TaintLevel.TRUSTED
        return TaintLevel.SANITIZED


class OutputPolicyVerdict(str, Enum):
    """Espelho fiel do contrato `arkhe-prompt-detector::OutputVerdict` (`arkhe#796`)."""

    ALLOW = "allow"
    BLOCK = "block"


class EvidenceTransitionError(ExperimentContractError):
    """Exceção fail-closed para violações dos invariantes `SS-I17`–`SS-I20`."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "evidence_transition_rejected",
        invariant: str = "SS-I19",
        current_state: EvidenceState | None = None,
        requested_state: EvidenceState | None = None,
        demoted_state: EvidenceState | None = None,
        mitigations: tuple[str, ...] = (),
    ) -> None:
        super().__init__(message, reason=reason, invariant=invariant)
        self.current_state = current_state
        self.requested_state = requested_state
        self.demoted_state = demoted_state
        self.mitigations = mitigations


@dataclass(frozen=True)
class OutputPolicyDecision:
    """Resultado tipado retornado por um adaptador de `OutputPolicyProxy` (`arkhe#796`)."""

    verdict: OutputPolicyVerdict
    reason: str = ""
    matched_rules: tuple[str, ...] = ()


@runtime_checkable
class OutputPolicyProxyProtocol(Protocol):
    """Protocolo de acoplamento ao `OutputPolicyProxy` sem duplicar classificadores."""

    def evaluate(self, payload: Mapping[str, Any]) -> OutputPolicyDecision:
        """Avalia o payload recuperado e retorna `OutputPolicyDecision`."""
        ...


@dataclass(frozen=True)
class RetrievedMemoryRecord:
    """Registro de memória recuperada sujeito à política de isolamento `SS-I17`."""

    memory_id: str
    source: str
    content_sha256: str
    taint_level: TaintLevel | str | None
    boundary_taint: TaintLevel | str | None = None
    sanitized: bool = False
    sanitizer_receipt_digest: str | None = None
    output_policy_verdict: OutputPolicyVerdict | str | None = None
    matched_rules: tuple[str, ...] = ()
    injection_taint_detected: bool = False


@dataclass(frozen=True)
class MemoryIsolationDecision:
    """Decisão fail-closed do guarda de memória recuperada (`SS-I17`, `TM-16..TM-17`)."""

    allowed: bool
    propagated_taint: TaintLevel
    isolation_boundary: str
    reason: str
    mitigations: tuple[str, ...] = ()


class RetrievedMemoryTaintGuard:
    """Guarda fail-closed de isolamento de memória recuperada (`SS-I17`, `TM-16..TM-17`)."""

    def __init__(
        self,
        *,
        require_sanitization_for_untrusted: bool = True,
        require_output_policy_allow: bool = True,
        output_policy_proxy: OutputPolicyProxyProtocol | None = None,
    ) -> None:
        self.require_sanitization_for_untrusted = require_sanitization_for_untrusted
        self.require_output_policy_allow = require_output_policy_allow
        self.output_policy_proxy = output_policy_proxy

    def evaluate(
        self,
        record: RetrievedMemoryRecord,
        *,
        allow_as_instruction: bool = False,
    ) -> MemoryIsolationDecision:
        """Avalia um registro de memória recuperada e retorna a decisão de isolamento."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")

    def enforce(
        self,
        record: RetrievedMemoryRecord,
        *,
        allow_as_instruction: bool = False,
    ) -> MemoryIsolationDecision:
        """Aplica o guarda fail-closed, lançando `EvidenceTransitionError` quando bloqueado."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")


@dataclass(frozen=True)
class ManifestSignatureMetadata:
    """Metadados criptográficos de assinatura de manifesto (`SS-I18`, `TM-18..TM-20`)."""

    signature_label: CryptoSignatureLabel | str | None
    algorithm: str
    claimed_pqc: bool = False
    signer_key_id: str | None = None
    signature_hex: str | None = None
    pubkey_hex: str | None = None
    manifest_digest_sha256: str | None = None


@dataclass(frozen=True)
class ManifestCheckResult:
    """Resultado determinístico da verificação de `MANIFEST.sha256` e rótulo criptográfico."""

    valid: bool
    files_checked: int
    manifest_sha256: str
    signature_label: CryptoSignatureLabel | None
    is_pqc: bool
    reasons: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ()


class TamperEvidentManifestCheck:
    """Verificador anti-adulteração de `MANIFEST.sha256` e rótulos PQC/clássicos (`SS-I18`)."""

    def __init__(self, *, require_pqc: bool = False) -> None:
        self.require_pqc = require_pqc

    def verify_signature_label(
        self,
        metadata: ManifestSignatureMetadata,
    ) -> tuple[CryptoSignatureLabel | None, bool, tuple[str, ...]]:
        """Valida consistência entre rótulo criptográfico, algoritmo e comprimentos."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")

    def verify_manifest_file(
        self,
        root_dir: Path,
        *,
        manifest_path: Path | None = None,
        signature_metadata: ManifestSignatureMetadata,
    ) -> ManifestCheckResult:
        """Valida integridade `SHA-256` (`ADR-021`) e rótulo criptográfico do manifesto."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")

    def enforce_manifest_file(
        self,
        root_dir: Path,
        *,
        manifest_path: Path | None = None,
        signature_metadata: ManifestSignatureMetadata,
    ) -> ManifestCheckResult:
        """Aplica validação fail-closed, lançando `EvidenceTransitionError` em qualquer falha."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")


@dataclass(frozen=True)
class EvidenceArtifact:
    """Artefato reproduzível anexado a uma promoção da escada de evidência (`SS-I19..SS-I20`)."""

    artifact_id: str
    stage: EvidenceState
    reproducible_command: str
    artifact_sha256: str
    artifact_kind: ArtifactKind = ArtifactKind.MEASUREMENT
    source_manifest_result: ManifestCheckResult | None = None
    external_verifier_id: str | None = None
    assurance_status: AssuranceGateStatus | None = None


@dataclass(frozen=True)
class M7GateDecision:
    """Registro auditável e determinístico de uma avaliação no `M7GovernanceGate`."""

    allowed: bool
    previous_state: EvidenceState
    requested_state: EvidenceState
    effective_state: EvidenceState
    demoted: bool
    reasons: tuple[str, ...] = ()
    invariants: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ()
    receipt_digest: str = ""
    schema_version: str = SOFTSPACE2_M7_SCHEMA_VERSION


class M7GovernanceGate:
    """Máquina de estados fail-closed do módulo M7 (Governança & Evidência)."""

    def __init__(
        self,
        *,
        initial_state: EvidenceState = EvidenceState.SPECIFIED,
        taint_guard: RetrievedMemoryTaintGuard | None = None,
        manifest_check: TamperEvidentManifestCheck | None = None,
    ) -> None:
        self._state: EvidenceState = initial_state
        self.taint_guard = taint_guard or RetrievedMemoryTaintGuard()
        self.manifest_check = manifest_check or TamperEvidentManifestCheck()
        self.artifacts_by_stage: dict[EvidenceState, EvidenceArtifact] = {}
        self.history: list[M7GateDecision] = []

    @property
    def state(self) -> EvidenceState:
        """Retorna o estado efetivo atual na escada de evidência."""
        return self._state

    def promote(
        self,
        target_state: EvidenceState,
        *,
        artifact: EvidenceArtifact | None = None,
        memory_records: Sequence[RetrievedMemoryRecord] = (),
        manifest_root: Path | None = None,
        manifest_path: Path | None = None,
        manifest_signature: ManifestSignatureMetadata | None = None,
        raise_on_failure: bool = True,
    ) -> M7GateDecision:
        """Promove a evidência exatamente um degrau ou falha fechado com rebaixamento."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")

    def evaluate_claim(
        self,
        claimed_state: EvidenceState,
        *,
        artifacts: Mapping[EvidenceState, EvidenceArtifact] | None = None,
        memory_records: Sequence[RetrievedMemoryRecord] = (),
        manifest_root: Path | None = None,
        manifest_path: Path | None = None,
        manifest_signature: ManifestSignatureMetadata | None = None,
    ) -> M7GateDecision:
        """Avalia uma alegação de estágio e rebaixa automaticamente se faltarem pré-requisitos."""
        raise NotImplementedError("Interface M7 declarada; implementação pendente no Commit 2.")
