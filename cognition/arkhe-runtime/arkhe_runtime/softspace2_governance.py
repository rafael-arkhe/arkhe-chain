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
  alegação que pule estágios ou careça de artefato reproduzível;
- `F0-I03`: recibos de decisão M7 são canonicalizados exclusivamente sob
  `UTF-8 -> NFC -> RFC 8785 JCS` via `arkhe_runtime.experiment_contract.jcs_canonical_bytes`,
  falhando fechado para `NaN`/`Inf` e colisões de chave após normalização NFC.
"""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from arkhe_runtime.eval_receipt import verify_exact_digest
from arkhe_runtime.experiment_contract import (
    ArtifactKind,
    ExperimentContractError,
    jcs_canonical_bytes,
)
from arkhe_runtime.independent_assurance import AssuranceGateStatus

SOFTSPACE2_M7_SCHEMA_VERSION = "arkhe.softspace2.m7-governance.v1"
M7_EVIDENCE_RECEIPT_DOMAIN = b"ARKHE:SOFTSPACE2:M7:EVIDENCE:v1\x00"
TAINT_LEVEL_FIELD = "taint_level"

_ED25519_SIG_BYTES = 64
_ML_DSA_VALID_SIG_BYTES: frozenset[int] = frozenset({2420, 3309, 4627})
_SLH_DSA_MIN_SIG_BYTES = 7856

_CLASSICAL_ED25519_ALIASES: frozenset[str] = frozenset(
    {
        "ed25519",
        "ed25519-dalek",
        "classical-ed25519",
    }
)
_PQC_ML_DSA_ALIASES: frozenset[str] = frozenset(
    {
        "ml-dsa",
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
        "fips-204",
        "fips204",
        "pqc-fips-204-ml-dsa",
    }
)
_PQC_SLH_DSA_ALIASES: frozenset[str] = frozenset(
    {
        "slh-dsa",
        "slh-dsa-128s",
        "slh-dsa-sha2-128s",
        "slh-dsa-sha2-128f",
        "slh-dsa-shake-128s",
        "fips-205",
        "fips205",
        "pqc-fips-205-slh-dsa",
    }
)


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


def _is_valid_sha256_hex(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64 or value != value.lower():
        return False
    if value == "0" * 64:
        return False
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False
    return len(raw) == 32


def _is_valid_hex(value: Any) -> bool:
    if not isinstance(value, str) or not value or len(value) % 2 != 0:
        return False
    try:
        raw = bytes.fromhex(value)
    except ValueError:
        return False
    return len(raw) * 2 == len(value)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _parse_taint_level(raw: TaintLevel | str | None) -> TaintLevel | None:
    if isinstance(raw, TaintLevel):
        return raw
    if not isinstance(raw, str):
        return None
    normalized = raw.strip().lower()
    for member in TaintLevel:
        if member.value == normalized:
            return member
    return None


def _parse_output_verdict(raw: OutputPolicyVerdict | str | None) -> OutputPolicyVerdict | None:
    if isinstance(raw, OutputPolicyVerdict):
        return raw
    if not isinstance(raw, str):
        return None
    normalized = raw.strip().lower()
    for member in OutputPolicyVerdict:
        if member.value == normalized:
            return member
    return None


def _parse_signature_label(raw: CryptoSignatureLabel | str | None) -> CryptoSignatureLabel | None:
    if isinstance(raw, CryptoSignatureLabel):
        return raw
    if not isinstance(raw, str):
        return None
    normalized = raw.strip().upper()
    for member in CryptoSignatureLabel:
        if member.value == normalized:
            return member
    return None


def _normalize_algorithm(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    return raw.strip().lower().replace("_", "-").replace(" ", "-")


def _compute_m7_receipt_digest(payload: Mapping[str, Any]) -> str:
    """Computa digest SHA-256 de recibo M7 sob `UTF-8 -> NFC -> RFC 8785 JCS` (`F0-I03`)."""
    return hashlib.sha256(M7_EVIDENCE_RECEIPT_DOMAIN + jcs_canonical_bytes(payload)).hexdigest()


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
        if not isinstance(record, RetrievedMemoryRecord):
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="invalid_memory_record_type",
                mitigations=("TM-16", "TM-17"),
            )

        if not isinstance(record.memory_id, str) or not record.memory_id.strip():
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="missing_memory_id",
                mitigations=("TM-16",),
            )

        if not isinstance(record.source, str) or not record.source.strip():
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="missing_memory_source",
                mitigations=("TM-16",),
            )

        if not _is_valid_sha256_hex(record.content_sha256):
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="invalid_memory_content_sha256",
                mitigations=("TM-16",),
            )

        parsed_taint = _parse_taint_level(record.taint_level)
        if parsed_taint is None:
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="missing_or_invalid_taint_level",
                mitigations=("TM-16", "TM-17"),
            )

        if record.boundary_taint is not None:
            parsed_boundary = _parse_taint_level(record.boundary_taint)
            if parsed_boundary is None:
                return MemoryIsolationDecision(
                    allowed=False,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    isolation_boundary="blocked",
                    reason="invalid_boundary_taint",
                    mitigations=("TM-16", "TM-17"),
                )
            if parsed_boundary is not parsed_taint:
                return MemoryIsolationDecision(
                    allowed=False,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    isolation_boundary="blocked",
                    reason="boundary_taint_mismatch",
                    mitigations=("TM-16", "TM-17"),
                )

        if record.injection_taint_detected:
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="prompt_injection_taint_detected",
                mitigations=("TM-16", "TM-17"),
            )

        if (
            parsed_taint is TaintLevel.EXTERNAL_UNTRUSTED
            and self.require_sanitization_for_untrusted
            and not record.sanitized
        ):
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="unsanitized_untrusted_memory",
                mitigations=("TM-16", "TM-17"),
            )

        if parsed_taint is TaintLevel.SANITIZED and not record.sanitized:
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="missing_sanitization_attestation",
                mitigations=("TM-16",),
            )

        if record.sanitizer_receipt_digest is not None and not _is_valid_sha256_hex(
            record.sanitizer_receipt_digest
        ):
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="invalid_sanitizer_receipt_digest",
                mitigations=("TM-16",),
            )

        if record.matched_rules:
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="output_policy_rules_triggered",
                mitigations=("TM-16", "TM-17"),
            )

        if self.output_policy_proxy is not None:
            proxy_payload = {
                "memory_id": record.memory_id,
                "source": record.source,
                "content_sha256": record.content_sha256,
                TAINT_LEVEL_FIELD: parsed_taint.value,
                "sanitized": record.sanitized,
            }
            try:
                proxy_decision = self.output_policy_proxy.evaluate(proxy_payload)
            except Exception:
                return MemoryIsolationDecision(
                    allowed=False,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    isolation_boundary="blocked",
                    reason="output_policy_proxy_error",
                    mitigations=("TM-16", "TM-17"),
                )
            if (
                not isinstance(proxy_decision, OutputPolicyDecision)
                or proxy_decision.verdict is not OutputPolicyVerdict.ALLOW
                or bool(proxy_decision.matched_rules)
            ):
                return MemoryIsolationDecision(
                    allowed=False,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    isolation_boundary="blocked",
                    reason="output_policy_proxy_blocked",
                    mitigations=("TM-16", "TM-17"),
                )

        if record.output_policy_verdict is not None:
            parsed_verdict = _parse_output_verdict(record.output_policy_verdict)
            if parsed_verdict is not OutputPolicyVerdict.ALLOW:
                return MemoryIsolationDecision(
                    allowed=False,
                    propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                    isolation_boundary="blocked",
                    reason="output_policy_verdict_blocked",
                    mitigations=("TM-16", "TM-17"),
                )
        elif (
            self.output_policy_proxy is None
            and self.require_output_policy_allow
            and parsed_taint is not TaintLevel.TRUSTED
        ):
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=TaintLevel.EXTERNAL_UNTRUSTED,
                isolation_boundary="blocked",
                reason="missing_output_policy_verdict",
                mitigations=("TM-16", "TM-17"),
            )

        propagated = parsed_taint.propagate_after_sanitization()
        if allow_as_instruction and propagated is not TaintLevel.TRUSTED:
            return MemoryIsolationDecision(
                allowed=False,
                propagated_taint=propagated,
                isolation_boundary="blocked",
                reason="retrieved_memory_instruction_escalation_forbidden",
                mitigations=("TM-16", "TM-17"),
            )

        boundary = "trusted_internal" if propagated is TaintLevel.TRUSTED else "data_plane_only"
        return MemoryIsolationDecision(
            allowed=True,
            propagated_taint=propagated,
            isolation_boundary=boundary,
            reason="memory_isolated_and_allowed",
            mitigations=("TM-16", "TM-17"),
        )

    def enforce(
        self,
        record: RetrievedMemoryRecord,
        *,
        allow_as_instruction: bool = False,
    ) -> MemoryIsolationDecision:
        """Aplica o guarda fail-closed, lançando `EvidenceTransitionError` quando bloqueado."""
        decision = self.evaluate(record, allow_as_instruction=allow_as_instruction)
        if not decision.allowed:
            raise EvidenceTransitionError(
                f"FAIL_CLOSED: SS-I17 bloqueou memória recuperada ({decision.reason}).",
                reason=decision.reason,
                invariant="SS-I17",
                mitigations=decision.mitigations,
            )
        return decision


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
    fips204_context: str | None = None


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
        reasons: list[str] = []
        if not isinstance(metadata, ManifestSignatureMetadata):
            return None, False, ("invalid_signature_metadata",)

        label = _parse_signature_label(metadata.signature_label)
        if label is None:
            reasons.append("missing_or_invalid_signature_label")
            return None, False, tuple(reasons)

        algo = _normalize_algorithm(metadata.algorithm)
        if algo.startswith("ml-dsa") and algo.endswith("-eth"):
            reasons.append("forbidden_ml_dsa_eth_variant")
        elif algo in _CLASSICAL_ED25519_ALIASES:
            if label.is_pqc or metadata.claimed_pqc:
                reasons.append("ed25519_mislabeled_as_pqc")
        elif algo in _PQC_ML_DSA_ALIASES:
            if label is not CryptoSignatureLabel.PQC_FIPS_204_ML_DSA:
                reasons.append("algorithm_signature_label_mismatch")
        elif algo in _PQC_SLH_DSA_ALIASES:
            if label is not CryptoSignatureLabel.PQC_FIPS_205_SLH_DSA:
                reasons.append("algorithm_signature_label_mismatch")
        else:
            reasons.append("unknown_signature_algorithm")

        if (
            label is CryptoSignatureLabel.PQC_FIPS_204_ML_DSA
            and metadata.fips204_context is not None
        ):
            ctx_bytes = metadata.fips204_context.encode("utf-8")
            if not metadata.fips204_context.strip() or len(ctx_bytes) > 255:
                reasons.append("invalid_fips204_context")

        if label is CryptoSignatureLabel.CLASSICAL_ED25519 and metadata.claimed_pqc:
            if "ed25519_mislabeled_as_pqc" not in reasons:
                reasons.append("ed25519_mislabeled_as_pqc")

        if self.require_pqc and not label.is_pqc:
            reasons.append("pqc_signature_label_required")

        if metadata.signature_hex is not None:
            if not _is_valid_hex(metadata.signature_hex):
                reasons.append("invalid_signature_hex")
            else:
                sig_len = len(metadata.signature_hex) // 2
                if label is CryptoSignatureLabel.CLASSICAL_ED25519:
                    if sig_len != _ED25519_SIG_BYTES:
                        reasons.append("invalid_ed25519_signature_length")
                elif label is CryptoSignatureLabel.PQC_FIPS_204_ML_DSA:
                    if sig_len == _ED25519_SIG_BYTES:
                        if "ed25519_mislabeled_as_pqc" not in reasons:
                            reasons.append("ed25519_mislabeled_as_pqc")
                    elif sig_len not in _ML_DSA_VALID_SIG_BYTES:
                        reasons.append("invalid_ml_dsa_signature_length")
                elif label is CryptoSignatureLabel.PQC_FIPS_205_SLH_DSA:
                    if sig_len == _ED25519_SIG_BYTES:
                        if "ed25519_mislabeled_as_pqc" not in reasons:
                            reasons.append("ed25519_mislabeled_as_pqc")
                    elif sig_len < _SLH_DSA_MIN_SIG_BYTES:
                        reasons.append("invalid_slh_dsa_signature_length")

        return label, label.is_pqc, tuple(reasons)

    def verify_manifest_file(
        self,
        root_dir: Path,
        *,
        manifest_path: Path | None = None,
        signature_metadata: ManifestSignatureMetadata,
    ) -> ManifestCheckResult:
        """Valida integridade `SHA-256` (`ADR-021`) e rótulo criptográfico do manifesto."""
        label, is_pqc, label_reasons = self.verify_signature_label(signature_metadata)
        reasons: list[str] = list(label_reasons)

        root_resolved = Path(root_dir).resolve()
        target_manifest = (
            Path(manifest_path).resolve()
            if manifest_path is not None
            else (root_resolved / "MANIFEST.sha256").resolve()
        )
        if not root_resolved.is_dir():
            reasons.append("manifest_root_not_found")
            return ManifestCheckResult(
                valid=False,
                files_checked=0,
                manifest_sha256="",
                signature_label=label,
                is_pqc=is_pqc,
                reasons=tuple(reasons),
                mitigations=("TM-18", "TM-19", "TM-20"),
            )

        if not target_manifest.is_file():
            reasons.append("manifest_file_not_found")
            return ManifestCheckResult(
                valid=False,
                files_checked=0,
                manifest_sha256="",
                signature_label=label,
                is_pqc=is_pqc,
                reasons=tuple(reasons),
                mitigations=("TM-18", "TM-19", "TM-20"),
            )

        manifest_bytes = target_manifest.read_bytes()
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

        if signature_metadata.manifest_digest_sha256 is not None:
            digest_check = verify_exact_digest(
                manifest_sha256,
                signature_metadata.manifest_digest_sha256,
                field_name="manifest_digest_sha256",
            )
            if not digest_check.passed:
                reasons.append("manifest_digest_mismatch")

        lines = [line for line in manifest_bytes.decode("utf-8").splitlines() if line.strip()]
        if not lines:
            reasons.append("empty_source_manifest")

        files_checked = 0
        ops_local_root = (root_resolved / "ops" / "local").resolve()
        for line in lines:
            if "  " not in line:
                reasons.append("malformed_manifest_entry")
                continue
            expected, rel_name = line.split("  ", 1)
            if not _is_valid_sha256_hex(expected):
                reasons.append("invalid_manifest_entry_sha256")
                continue
            entry_path = (root_resolved / rel_name).resolve()
            if not entry_path.is_relative_to(root_resolved):
                reasons.append("manifest_path_leaves_root")
                continue
            if entry_path.is_relative_to(ops_local_root) or (
                entry_path.name.startswith(".env")
                and entry_path.name not in {".env.example", ".env.template"}
            ):
                reasons.append("local_credentials_in_manifest")
                continue
            if not entry_path.is_file():
                reasons.append(f"manifest_entry_missing:{rel_name}")
                continue
            actual = _sha256_file(entry_path)
            if not verify_exact_digest(actual, expected, field_name=rel_name).passed:
                reasons.append(f"manifest_entry_sha256_mismatch:{rel_name}")
                continue
            files_checked += 1

        return ManifestCheckResult(
            valid=len(reasons) == 0,
            files_checked=files_checked,
            manifest_sha256=manifest_sha256,
            signature_label=label,
            is_pqc=is_pqc,
            reasons=tuple(reasons),
            mitigations=("TM-18", "TM-19", "TM-20"),
        )

    def enforce_manifest_file(
        self,
        root_dir: Path,
        *,
        manifest_path: Path | None = None,
        signature_metadata: ManifestSignatureMetadata,
    ) -> ManifestCheckResult:
        """Aplica validação fail-closed, lançando `EvidenceTransitionError` em qualquer falha."""
        result = self.verify_manifest_file(
            root_dir,
            manifest_path=manifest_path,
            signature_metadata=signature_metadata,
        )
        if not result.valid:
            primary_reason = result.reasons[0] if result.reasons else "manifest_verification_failed"
            raise EvidenceTransitionError(
                f"FAIL_CLOSED: SS-I18 rejeitou manifesto ({', '.join(result.reasons)}).",
                reason=primary_reason,
                invariant="SS-I18",
                mitigations=result.mitigations,
            )
        return result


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
        if not isinstance(initial_state, EvidenceState):
            raise EvidenceTransitionError(
                "FAIL_CLOSED: initial_state deve ser um EvidenceState válido.",
                reason="invalid_initial_state",
                invariant="SS-I19",
            )
        self._state: EvidenceState = initial_state
        self.taint_guard = taint_guard or RetrievedMemoryTaintGuard()
        self.manifest_check = manifest_check or TamperEvidentManifestCheck()
        self.artifacts_by_stage: dict[EvidenceState, EvidenceArtifact] = {}
        self.history: list[M7GateDecision] = []

    @property
    def state(self) -> EvidenceState:
        """Retorna o estado efetivo atual na escada de evidência."""
        return self._state

    def _validate_artifact(
        self,
        artifact: EvidenceArtifact | None,
        expected_stage: EvidenceState,
    ) -> tuple[str, ...]:
        reasons: list[str] = []
        if artifact is None or not isinstance(artifact, EvidenceArtifact):
            return ("missing_reproducible_artifact",)
        if artifact.artifact_kind is ArtifactKind.FORECAST:
            reasons.append("forecast_forbidden_as_evidence")
        if artifact.stage is not expected_stage:
            reasons.append("artifact_stage_mismatch")
        if not isinstance(artifact.artifact_id, str) or not artifact.artifact_id.strip():
            reasons.append("missing_artifact_id")
        if (
            not isinstance(artifact.reproducible_command, str)
            or not artifact.reproducible_command.strip()
        ):
            reasons.append("missing_reproducible_command")
        if not _is_valid_sha256_hex(artifact.artifact_sha256):
            reasons.append("invalid_artifact_sha256")
        if (
            artifact.source_manifest_result is not None
            and not artifact.source_manifest_result.valid
        ):
            reasons.append("attached_manifest_check_invalid")
        if expected_stage is EvidenceState.INDEPENDENTLY_REPRODUCED:
            if (
                not isinstance(artifact.external_verifier_id, str)
                or not artifact.external_verifier_id.strip()
            ):
                reasons.append("missing_external_verifier_id")
            if (
                artifact.assurance_status is not None
                and artifact.assurance_status is not AssuranceGateStatus.VERIFIED_IN_PROTOCOL_SCOPE
            ):
                reasons.append("independent_assurance_not_verified_in_protocol_scope")
        return tuple(reasons)

    def _compute_demoted_state(self, current: EvidenceState) -> EvidenceState:
        if current is EvidenceState.SPECIFIED:
            return EvidenceState.SPECIFIED
        highest = EvidenceState.SPECIFIED
        for stage in EVIDENCE_LADDER[1 : current.rank]:
            art = self.artifacts_by_stage.get(stage)
            if art is not None and not self._validate_artifact(art, stage):
                highest = stage
            else:
                break
        return highest

    def _build_decision(
        self,
        *,
        allowed: bool,
        previous_state: EvidenceState,
        requested_state: EvidenceState,
        effective_state: EvidenceState,
        demoted: bool,
        reasons: Sequence[str],
        invariants: Sequence[str],
        mitigations: Sequence[str],
    ) -> M7GateDecision:
        unique_reasons = tuple(dict.fromkeys(reasons))
        unique_invariants = tuple(dict.fromkeys(invariants))
        unique_mitigations = tuple(dict.fromkeys(mitigations))
        receipt_payload = {
            "schema_version": SOFTSPACE2_M7_SCHEMA_VERSION,
            "allowed": allowed,
            "previous_state": previous_state.value,
            "requested_state": requested_state.value,
            "effective_state": effective_state.value,
            "demoted": demoted,
            "reasons": list(unique_reasons),
            "invariants": list(unique_invariants),
            "mitigations": list(unique_mitigations),
        }
        return M7GateDecision(
            allowed=allowed,
            previous_state=previous_state,
            requested_state=requested_state,
            effective_state=effective_state,
            demoted=demoted,
            reasons=unique_reasons,
            invariants=unique_invariants,
            mitigations=unique_mitigations,
            receipt_digest=_compute_m7_receipt_digest(receipt_payload),
        )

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
        previous_state = self._state
        if not isinstance(target_state, EvidenceState):
            raise EvidenceTransitionError(
                "FAIL_CLOSED: target_state deve ser um EvidenceState válido.",
                reason="invalid_target_state",
                invariant="SS-I19",
                current_state=previous_state,
                demoted_state=self._compute_demoted_state(previous_state),
            )

        reasons: list[str] = []
        invariants: list[str] = []
        mitigations: list[str] = []

        # 1. Transição estrita passo a passo (SS-I19)
        if target_state.rank > previous_state.rank + 1:
            reasons.append("evidence_stage_skip_forbidden")
            invariants.extend(("SS-I19", "SS-I20"))
        elif target_state.rank <= previous_state.rank:
            reasons.append("non_monotonic_evidence_promotion")
            invariants.append("SS-I19")

        # 2. Artefato reproduzível obrigatório (SS-I20 + F0-I08)
        artifact_reasons = self._validate_artifact(artifact, target_state)
        if artifact_reasons:
            reasons.extend(artifact_reasons)
            invariants.append("SS-I20")

        # 3. Isolamento de memória recuperada (SS-I17, TM-16..TM-17)
        for mem_record in memory_records:
            mem_decision = self.taint_guard.evaluate(mem_record)
            if not mem_decision.allowed:
                reasons.append(mem_decision.reason)
                invariants.append("SS-I17")
                mitigations.extend(mem_decision.mitigations)

        # 4. Manifesto anti-adulteração e rótulo criptográfico explícito (SS-I18, TM-18..TM-20)
        if manifest_root is not None or manifest_signature is not None:
            if manifest_root is None or manifest_signature is None:
                reasons.append("incomplete_manifest_verification_inputs")
                invariants.append("SS-I18")
                mitigations.extend(("TM-18", "TM-19", "TM-20"))
            else:
                manifest_result = self.manifest_check.verify_manifest_file(
                    manifest_root,
                    manifest_path=manifest_path,
                    signature_metadata=manifest_signature,
                )
                if not manifest_result.valid:
                    reasons.extend(manifest_result.reasons)
                    invariants.append("SS-I18")
                    mitigations.extend(manifest_result.mitigations)

        if reasons:
            demoted_state = self._compute_demoted_state(previous_state)
            self._state = demoted_state
            decision = self._build_decision(
                allowed=False,
                previous_state=previous_state,
                requested_state=target_state,
                effective_state=demoted_state,
                demoted=True,
                reasons=reasons,
                invariants=invariants or ("SS-I19",),
                mitigations=mitigations,
            )
            self.history.append(decision)
            if raise_on_failure:
                raise EvidenceTransitionError(
                    "FAIL_CLOSED: promoção "
                    f"{previous_state.value} -> {target_state.value} rejeitada e "
                    f"rebaixada para {demoted_state.value} ({', '.join(decision.reasons)}).",
                    reason=decision.reasons[0],
                    invariant=decision.invariants[0],
                    current_state=previous_state,
                    requested_state=target_state,
                    demoted_state=demoted_state,
                    mitigations=decision.mitigations,
                )
            return decision

        assert artifact is not None
        self.artifacts_by_stage[target_state] = artifact
        self._state = target_state
        decision = self._build_decision(
            allowed=True,
            previous_state=previous_state,
            requested_state=target_state,
            effective_state=target_state,
            demoted=False,
            reasons=("evidence_stage_promoted",),
            invariants=("SS-I17", "SS-I18", "SS-I19", "SS-I20"),
            mitigations=("TM-16", "TM-17", "TM-18", "TM-19", "TM-20"),
        )
        self.history.append(decision)
        return decision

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
        previous_state = self._state
        stage_artifacts = artifacts if artifacts is not None else self.artifacts_by_stage
        reasons: list[str] = []
        invariants: list[str] = []
        mitigations: list[str] = []

        # Valida memória recuperada (SS-I17)
        for mem_record in memory_records:
            mem_decision = self.taint_guard.evaluate(mem_record)
            if not mem_decision.allowed:
                reasons.append(mem_decision.reason)
                invariants.append("SS-I17")
                mitigations.extend(mem_decision.mitigations)

        # Valida manifesto quando fornecido (SS-I18)
        if manifest_root is not None or manifest_signature is not None:
            if manifest_root is None or manifest_signature is None:
                reasons.append("incomplete_manifest_verification_inputs")
                invariants.append("SS-I18")
                mitigations.extend(("TM-18", "TM-19", "TM-20"))
            else:
                manifest_result = self.manifest_check.verify_manifest_file(
                    manifest_root,
                    manifest_path=manifest_path,
                    signature_metadata=manifest_signature,
                )
                if not manifest_result.valid:
                    reasons.extend(manifest_result.reasons)
                    invariants.append("SS-I18")
                    mitigations.extend(manifest_result.mitigations)

        if reasons:
            self._state = EvidenceState.SPECIFIED
            decision = self._build_decision(
                allowed=False,
                previous_state=previous_state,
                requested_state=claimed_state,
                effective_state=EvidenceState.SPECIFIED,
                demoted=True,
                reasons=reasons,
                invariants=invariants,
                mitigations=mitigations,
            )
            self.history.append(decision)
            return decision

        highest_valid = EvidenceState.SPECIFIED
        for stage in EVIDENCE_LADDER[1 : claimed_state.rank + 1]:
            art = stage_artifacts.get(stage)
            stage_errors = self._validate_artifact(art, stage)
            if stage_errors:
                reasons.append(f"missing_or_invalid_stage:{stage.value}")
                reasons.extend(stage_errors)
                invariants.extend(("SS-I19", "SS-I20"))
                break
            highest_valid = stage

        demoted = highest_valid is not claimed_state
        allowed = not demoted
        self._state = highest_valid
        decision = self._build_decision(
            allowed=allowed,
            previous_state=previous_state,
            requested_state=claimed_state,
            effective_state=highest_valid,
            demoted=demoted,
            reasons=reasons or ("evidence_claim_verified",),
            invariants=invariants or ("SS-I19", "SS-I20"),
            mitigations=mitigations,
        )
        self.history.append(decision)
        return decision
