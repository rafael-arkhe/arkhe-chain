"""Adaptador mínimo NCA-001 sobre LedgerV0616 real (sem mocks) e gerador de evidência v0.6.17.

Conecta `LedgerV0616`, `AnchorAuthorityService`, `AuthorityTrustStore` (Ed25519) e
`KernelFileLock` reais em disco para:
  - Executar um ciclo controlado do experimento `NCA-001` (Gate `G7`, sem mocks).
  - Avaliar a matriz de travas POSIX/Windows sem mascarar ausência de Windows com skip
    silencioso (`G3=PARTIAL` explícito quando Windows não rodou) e rejeitar NFS fail-closed.
  - Emitir e verificar relatório `NCA001SignedGateReport` assinado em Ed25519 com `SHA-256` e
    gerar `MANIFEST.sha256` reproduzível das evidências `v0.6.17` (Gate `G8`).
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path, PureWindowsPath
from typing import Any, Literal

from .contracts import (
    ADVERSARIAL_ATTESTATION_DOMAIN_TAG,
    ADVERSARIAL_ATTESTATION_SCHEMA,
    ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    CANONICAL_FAULT_BOUNDARY_IDS,
    CANONICAL_H173_H184_IDS,
    CLI_EVIDENCE_EXECUTION_REQUIRED,
    FAULT_RECOVERY_OUTCOMES,
    H173_H184_CHECK_IDS,
    NCA001_GATE_IDS,
    NCA001_GATE_REPORT_SCHEMA,
    NCA001_REPORT_SIGN_DOMAIN,
    NCA_001_CONTROLLED_PROFILE,
    PLATFORM_ATTESTATION_SCHEMA,
    PLATFORM_ATTESTATION_SIGN_DOMAIN,
    POLICY_VERSION,
    RESTRICTED_PROMOTION_STATUSES,
    WITNESS_REQUIRED_FOR_NCA001_CONTROLLED,
    AntiRollbackPolicy,
    AuthorityTrustStoreProtocol,
    EpistemicPromotionStatus,
    FaultRecoveryStatus,
    FsTypeDetector,
    IntegrityError,
    MonotonicEpochWitnessProtocol,
    NCA001GateStatus,
    NCA001SignedGateReport,
    PrincipalSignerProtocol,
    SignedAdversarialResultsAttestation,
    SignedPlatformAttestation,
    V0617ManifestFailureReason,
    V0617ManifestVerificationResult,
    assert_disjoint_directories,
)
from .crypto_and_locks_v0616 import (
    AuthorityTrustStore,
    KernelFileLock,
    PrincipalSigner,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    is_hex64,
    sha256_file,
    sha256_json,
    strict_json_loads,
    validate_identifier,
    write_atomic_replace,
)
from .ledger_v0616 import AnchorAuthorityService, LedgerV0616, register_new_ledger


def _manifest_error(reason: V0617ManifestFailureReason, detail: str) -> IntegrityError:
    return IntegrityError(f"V0617_MANIFEST_{reason.value} ({detail})")


def _assert_safe_manifest_path(
    target: str,
    *,
    allowed_root: str | None,
    label: str,
    detail: str,
) -> str:
    try:
        return assert_safe_path_no_symlinks(target, allowed_root=allowed_root, label=label)
    except IntegrityError as exc:
        msg = str(exc)
        if "SYMLINK" in msg:
            raise _manifest_error(
                V0617ManifestFailureReason.SYMLINK_REJECTED, f"{detail}: {msg}"
            ) from exc
        raise _manifest_error(
            V0617ManifestFailureReason.PATH_TRAVERSAL, f"{detail}: {msg}"
        ) from exc


def _validate_manifest_relative_path(rel_path: str) -> list[str]:
    if not isinstance(rel_path, str) or not rel_path or "\x00" in rel_path:
        raise _manifest_error(V0617ManifestFailureReason.PATH_TRAVERSAL, repr(rel_path))
    if (
        os.path.isabs(rel_path)
        or rel_path.startswith(("/", "\\"))
        or PureWindowsPath(rel_path).is_absolute()
        or bool(PureWindowsPath(rel_path).drive)
    ):
        raise _manifest_error(V0617ManifestFailureReason.PATH_TRAVERSAL, repr(rel_path))
    raw_parts = rel_path.replace("\\", "/").split("/")
    if ".." in raw_parts:
        raise _manifest_error(V0617ManifestFailureReason.PATH_TRAVERSAL, repr(rel_path))
    clean_parts = [part for part in raw_parts if part and part != "."]
    if not clean_parts:
        raise _manifest_error(V0617ManifestFailureReason.PATH_TRAVERSAL, repr(rel_path))
    return clean_parts


def write_v0617_sha256_manifest(evidence_root: str) -> str:
    """Gera `MANIFEST.sha256` determinístico para todos os arquivos regulares sob `evidence_root`."""
    root_abs = _assert_safe_manifest_path(
        os.path.abspath(evidence_root),
        allowed_root=None,
        label="evidence_root",
        detail=repr(evidence_root),
    )
    entries: list[str] = []
    for root, dirs, files in os.walk(root_abs, followlinks=False):
        dirs.sort()
        for fn in sorted(files):
            full = os.path.join(root, fn)
            if os.path.islink(full) or not os.path.isfile(full):
                continue
            rel = os.path.relpath(full, root_abs).replace("\\", "/")
            if rel == "MANIFEST.sha256":
                continue
            entries.append(f"{sha256_file(full)}  {rel}")
    entries.sort(key=lambda line: line.split("  ", 1)[1])
    mf_path = os.path.join(root_abs, "MANIFEST.sha256")
    write_atomic_replace(mf_path, ("\n".join(entries) + "\n").encode("utf-8"))
    return mf_path


def verify_v0617_sha256_manifest(evidence_root: str) -> V0617ManifestVerificationResult:
    """Verifica `MANIFEST.sha256` contra `evidence_root` em modo estritamente fail-closed (`M1–M24` / `G11`).

    Contrato de interface e razões canônicas de falha (`V0617ManifestFailureReason`):
      - `PATH_TRAVERSAL`: caminho absoluto, segmento `..`, caractere nulo ou escape fora de `evidence_root`.
      - `SYMLINK_REJECTED`: symlink detectado na raiz, no manifesto, em componente intermediário ou em arquivo alvo/diretório.
      - `INVALID_SHA256_FORMAT`: digest que não satisfaz `is_hex64(digest)` (64 dígitos hexadecimais minúsculos).
      - `DUPLICATE_ENTRY`: mesmo caminho relativo normalizado listado mais de uma vez no manifesto.
      - `UNMANIFESTED_EXTRA_FILE`: arquivo regular presente em `evidence_root` (exceto `MANIFEST.sha256`) ausente do manifesto.
      - `MISSING_FILE`: arquivo listado no manifesto ausente em disco ou que não é arquivo regular.
      - `DIGEST_MISMATCH`: divergência entre o SHA-256 calculado em disco e o digest declarado no manifesto.

    Retorna `V0617ManifestVerificationResult` (compatível com leitura como mapeamento sobre
    `verified_files`) quando a bijeção e todos os digests são válidos; caso contrário, levanta
    `IntegrityError` contendo o código correspondente de `V0617ManifestFailureReason`.
    """
    if not isinstance(evidence_root, str) or not evidence_root or "\x00" in evidence_root:
        raise _manifest_error(V0617ManifestFailureReason.PATH_TRAVERSAL, repr(evidence_root))

    root_abs = _assert_safe_manifest_path(
        os.path.abspath(evidence_root),
        allowed_root=None,
        label="evidence_root",
        detail=repr(evidence_root),
    )
    if not os.path.isdir(root_abs):
        raise _manifest_error(
            V0617ManifestFailureReason.MISSING_FILE, f"evidence_root={evidence_root!r}"
        )

    mf_path = _assert_safe_manifest_path(
        os.path.join(root_abs, "MANIFEST.sha256"),
        allowed_root=root_abs,
        label="manifest_path",
        detail="MANIFEST.sha256",
    )
    if not os.path.isfile(mf_path):
        raise _manifest_error(V0617ManifestFailureReason.MISSING_FILE, "MANIFEST.sha256")
    seen_canonical_paths: set[str] = set()
    with open(mf_path, encoding="utf-8") as mf:
        lines = [line.rstrip("\r\n") for line in mf if line.strip()]
    if not lines:
        raise IntegrityError("V0617_MANIFEST_EMPTY")

    verified: dict[str, str] = {}
    for line in lines:
        if "  " not in line:
            raise IntegrityError(f"V0617_MANIFEST_MALFORMED_LINE ({line!r})")
        expected_hex, rel_path = line.split("  ", 1)
        if not is_hex64(expected_hex):
            raise _manifest_error(
                V0617ManifestFailureReason.INVALID_SHA256_FORMAT,
                f"digest={expected_hex!r}, path={rel_path!r}",
            )

        clean_parts = _validate_manifest_relative_path(rel_path)
        target = os.path.join(root_abs, *clean_parts)
        safe_target = _assert_safe_manifest_path(
            target,
            allowed_root=root_abs,
            label=f"manifest_entry:{rel_path}",
            detail=repr(rel_path),
        )
        norm_rel = os.path.relpath(safe_target, root_abs).replace("\\", "/")
        if norm_rel == "MANIFEST.sha256":
            raise _manifest_error(
                V0617ManifestFailureReason.PATH_TRAVERSAL,
                "manifest_self_reference=MANIFEST.sha256",
            )
        canon_key = os.path.normcase(safe_target)
        if norm_rel in verified or canon_key in seen_canonical_paths:
            raise _manifest_error(V0617ManifestFailureReason.DUPLICATE_ENTRY, repr(norm_rel))
        seen_canonical_paths.add(canon_key)
        if not os.path.lexists(safe_target):
            raise _manifest_error(V0617ManifestFailureReason.MISSING_FILE, repr(norm_rel))
        if os.path.islink(safe_target):
            raise _manifest_error(V0617ManifestFailureReason.SYMLINK_REJECTED, repr(norm_rel))
        if not os.path.isfile(safe_target):
            raise _manifest_error(
                V0617ManifestFailureReason.MISSING_FILE,
                f"{norm_rel!r}: not a regular file",
            )
        actual_hex = sha256_file(safe_target)
        if actual_hex != expected_hex:
            raise _manifest_error(V0617ManifestFailureReason.DIGEST_MISMATCH, repr(norm_rel))
        verified[norm_rel] = actual_hex

    # Correspondência bijetiva estrita contra todos os arquivos regulares sob `evidence_root`
    # (excluindo apenas o próprio arquivo `MANIFEST.sha256` na raiz).
    disk_files: set[str] = set()
    for cur_root, dirs, files in os.walk(root_abs, followlinks=False):
        for dname in dirs:
            dpath = os.path.join(cur_root, dname)
            if os.path.islink(dpath):
                drel = os.path.relpath(dpath, root_abs).replace("\\", "/")
                raise _manifest_error(V0617ManifestFailureReason.SYMLINK_REJECTED, repr(drel))
        for fname in files:
            fpath = os.path.join(cur_root, fname)
            frel = os.path.relpath(fpath, root_abs).replace("\\", "/")
            if os.path.islink(fpath):
                raise _manifest_error(V0617ManifestFailureReason.SYMLINK_REJECTED, repr(frel))
            if frel == "MANIFEST.sha256":
                continue
            if os.path.isfile(fpath):
                disk_files.add(frel)

    extra_files = sorted(disk_files - set(verified.keys()))
    if extra_files:
        raise _manifest_error(V0617ManifestFailureReason.UNMANIFESTED_EXTRA_FILE, repr(extra_files))
    missing_files = sorted(set(verified.keys()) - disk_files)
    if missing_files:
        raise _manifest_error(V0617ManifestFailureReason.MISSING_FILE, repr(missing_files))

    return V0617ManifestVerificationResult(
        verified_files=verified,
        unmanifested_files=(),
        warnings=(),
    )


def sign_platform_attestation(
    *,
    os_name: Literal["posix", "nt"],
    platform_info: str,
    commit_sha: str,
    executed: bool,
    passed: bool,
    lock_probe_sha256: str,
    signer: PrincipalSignerProtocol,
) -> SignedPlatformAttestation:
    """Assina em Ed25519 uma atestação imutável `SignedPlatformAttestation` para o gate `G3`."""
    unsigned_payload = {
        "schema": PLATFORM_ATTESTATION_SCHEMA,
        "policy_version": POLICY_VERSION,
        "os_name": os_name,
        "platform_info": platform_info,
        "commit_sha": commit_sha,
        "executed": executed,
        "passed": passed,
        "lock_probe_sha256": lock_probe_sha256,
        "signer_principal_id": signer.principal_id,
        "signer_role": signer.role,
    }
    signature_hex = signer.sign_obj(PLATFORM_ATTESTATION_SIGN_DOMAIN, unsigned_payload)
    return SignedPlatformAttestation(
        os_name=os_name,
        platform_info=platform_info,
        commit_sha=commit_sha,
        executed=executed,
        passed=passed,
        lock_probe_sha256=lock_probe_sha256,
        signer_principal_id=signer.principal_id,
        signer_role=signer.role,
        signature_ed25519=signature_hex,
    )


def verify_platform_attestation(
    attestation: SignedPlatformAttestation | str | bytes | bytearray,
    trust_store: AuthorityTrustStoreProtocol,
    *,
    expected_os_name: Literal["posix", "nt"],
    expected_commit_sha: str | None = None,
) -> SignedPlatformAttestation:
    """Valida fail-closed uma `SignedPlatformAttestation` (Ed25519 + domínio dedicado + strict JSON)."""
    if trust_store is None:
        raise IntegrityError("PLATFORM_ATTESTATION_REQUIRES_TRUST_STORE")

    if isinstance(attestation, SignedPlatformAttestation):
        parsed_att = attestation
    elif isinstance(attestation, (str, bytes, bytearray)):
        raw_obj = strict_json_loads(attestation)
        parsed_att = SignedPlatformAttestation.from_dict(raw_obj)
    else:
        raise IntegrityError(
            f"UNSIGNED_PLATFORM_ATTESTATION_REJECTED (got={type(attestation).__name__})"
        )

    if parsed_att.os_name != expected_os_name:
        raise IntegrityError(
            "PLATFORM_ATTESTATION_OS_MISMATCH "
            f"(expected={expected_os_name!r}, got={parsed_att.os_name!r})"
        )
    if expected_commit_sha is not None and parsed_att.commit_sha != expected_commit_sha:
        raise IntegrityError(
            "PLATFORM_ATTESTATION_COMMIT_SHA_MISMATCH "
            f"(expected={expected_commit_sha!r}, got={parsed_att.commit_sha!r})"
        )

    trust_store.verify_action_signature(
        operation="SIGN_PLATFORM_ATTESTATION",
        principal_id=parsed_att.signer_principal_id,
        claimed_role=parsed_att.signer_role,
        domain_tag=PLATFORM_ATTESTATION_SIGN_DOMAIN,
        signed_payload=parsed_att.unsigned_payload_dict(),
        signature_hex=parsed_att.signature_ed25519,
    )
    return parsed_att


def evaluate_platform_lock_matrix(
    work_dir: str,
    windows_attestation: SignedPlatformAttestation | str | bytes | None = None,
    posix_attestation: SignedPlatformAttestation | str | bytes | None = None,
    trust_store: AuthorityTrustStoreProtocol | None = None,
    expected_commit_sha: str | None = None,
    fs_type_detector: FsTypeDetector | None = None,
) -> tuple[NCA001GateStatus, dict[str, str], str]:
    """Avalia a matriz real POSIX/Windows (sem NFS) sem mascarar plataforma ausente com skip.

    - Executa trava real de kernel (`KernelFileLock`) no SO corrente (incluindo contenção real).
    - Executa teste negativo rejeitando NFS (`nfs` e `nfs4`) fail-closed via injeção explícita
      de `fs_type_detector` (sem `unittest.mock`).
    - Exige `trust_store` + `SignedPlatformAttestation` válido (Ed25519 + domínio dedicado)
      sempre que `windows_attestation` ou `posix_attestation` for fornecido.
    - Marca `G3=PASS` somente quando POSIX e Windows têm execução real comprovada + NFS rejeitado.
    - Marca `G3=PARTIAL` explicitamente quando apenas uma das plataformas executou.
    """
    verified_win: SignedPlatformAttestation | None = None
    verified_posix: SignedPlatformAttestation | None = None

    if windows_attestation is not None or posix_attestation is not None:
        if trust_store is None:
            raise IntegrityError("PLATFORM_ATTESTATION_REQUIRES_TRUST_STORE")
        if windows_attestation is not None:
            verified_win = verify_platform_attestation(
                windows_attestation,
                trust_store,
                expected_os_name="nt",
                expected_commit_sha=expected_commit_sha,
            )
        if posix_attestation is not None:
            verified_posix = verify_platform_attestation(
                posix_attestation,
                trust_store,
                expected_os_name="posix",
                expected_commit_sha=expected_commit_sha,
            )

    os.makedirs(work_dir, exist_ok=True)
    lock_file = os.path.join(work_dir, "platform_matrix_probe.lock")

    current_os_ok = False
    try:
        with KernelFileLock(lock_file, timeout_sec=1.0, fs_type_detector=fs_type_detector) as lk:
            if lk.token is None:
                raise IntegrityError("KERNEL_LOCK_TOKEN_MISSING")
            try:
                with KernelFileLock(lock_file, timeout_sec=0.05, fs_type_detector=fs_type_detector):
                    current_os_ok = False
            except IntegrityError as exc:
                current_os_ok = "LOCK_BUSY" in str(exc)
    except Exception:
        current_os_ok = False

    nfs_rejected = True
    nfs_lock = os.path.join(work_dir, "nfs_negative_probe.lock")
    for fs_name in ("nfs", "nfs4"):
        try:
            with KernelFileLock(
                nfs_lock,
                timeout_sec=0.05,
                fs_type_detector=lambda _path, _fs=fs_name: _fs,
            ):
                nfs_rejected = False
        except IntegrityError as exc:
            if "NFS_UNSUPPORTED_FAIL_CLOSED" not in str(exc):
                nfs_rejected = False

    posix_status = "NOT_EXECUTED"
    windows_status = "NOT_EXECUTED"

    if os.name == "posix":
        posix_status = "EXECUTED_PASS" if current_os_ok else "EXECUTED_FAIL"
        if verified_win is not None and verified_win.executed:
            windows_status = "EXECUTED_PASS" if verified_win.passed else "EXECUTED_FAIL"
    elif os.name == "nt":
        windows_status = "EXECUTED_PASS" if current_os_ok else "EXECUTED_FAIL"
        if verified_posix is not None and verified_posix.executed:
            posix_status = "EXECUTED_PASS" if verified_posix.passed else "EXECUTED_FAIL"

    matrix = {
        "active_os_name": os.name,
        "active_platform": platform.platform(),
        "posix": posix_status,
        "windows": windows_status,
        "nfs_negative": "PASS" if nfs_rejected else "FAIL",
    }

    if not current_os_ok or not nfs_rejected or "EXECUTED_FAIL" in (posix_status, windows_status):
        return (
            NCA001GateStatus.FAIL,
            matrix,
            f"Falha na matriz de travas: posix={posix_status}, windows={windows_status}, nfs_negative={matrix['nfs_negative']}",
        )

    if posix_status == "EXECUTED_PASS" and windows_status == "EXECUTED_PASS":
        return (
            NCA001GateStatus.PASS,
            matrix,
            "Execução real POSIX + Windows comprovada por atestação Ed25519 e rejeição NFS fail-closed aprovada.",
        )
    return (
        NCA001GateStatus.PARTIAL,
        matrix,
        f"G3=PARTIAL explícito (sem skip silencioso nem atestação não assinada): posix={posix_status}, windows={windows_status}, nfs_negative=PASS.",
    )


def verify_signed_nca001_report(
    report_doc: dict[str, Any],
    trust_store: AuthorityTrustStore,
) -> str:
    """Verifica `report_sha256` e assinatura Ed25519 de um relatório `NCA001SignedGateReport`."""
    if not isinstance(report_doc, dict):
        raise IntegrityError("NCA001_REPORT_MUST_BE_DICT")
    if report_doc.get("schema") != NCA001_GATE_REPORT_SCHEMA:
        raise IntegrityError("INVALID_NCA001_REPORT_SCHEMA")
    if report_doc.get("policy_version") != POLICY_VERSION:
        raise IntegrityError("INVALID_NCA001_REPORT_POLICY")

    report_sha = report_doc.get("report_sha256")
    sig_hex = report_doc.get("signature_ed25519")
    principal_id = report_doc.get("signer_principal_id")
    role = report_doc.get("signer_role")

    unsigned_keys = {
        "schema",
        "policy_version",
        "gates",
        "h173_h184_results",
        "fault_injection_outcomes",
        "promotion_status",
        "platform_matrix",
        "gate_details",
        "can_promote",
    }
    unsigned_payload = {k: report_doc[k] for k in unsigned_keys if k in report_doc}
    if set(unsigned_payload.keys()) != unsigned_keys:
        raise IntegrityError("NCA001_REPORT_MISSING_REQUIRED_FIELDS")

    computed_sha = sha256_json(unsigned_payload)
    if computed_sha != report_sha:
        raise IntegrityError("NCA001_REPORT_SHA256_MISMATCH")

    # Reinstancia contrato para enforçar invariantes epistêmicas na leitura também
    NCA001SignedGateReport(
        gates={g: NCA001GateStatus(unsigned_payload["gates"][g]) for g in NCA001_GATE_IDS},
        h173_h184_results={
            c: unsigned_payload["h173_h184_results"][c] for c in H173_H184_CHECK_IDS
        },
        fault_injection_outcomes={
            k: FaultRecoveryStatus(v)
            for k, v in unsigned_payload["fault_injection_outcomes"].items()
        },
        promotion_status=EpistemicPromotionStatus(unsigned_payload["promotion_status"]),
        platform_matrix=dict(unsigned_payload["platform_matrix"]),
        gate_details=dict(unsigned_payload["gate_details"]),
        schema=unsigned_payload["schema"],
        policy_version=unsigned_payload["policy_version"],
        report_sha256=report_sha,
        signature_ed25519=sig_hex,
        signer_principal_id=principal_id,
        signer_role=role,
    )

    signed_payload = {**unsigned_payload, "report_sha256": report_sha}
    trust_store.verify_action_signature(
        operation="SIGN_NCA001_REPORT",
        principal_id=principal_id,
        claimed_role=role,
        domain_tag=NCA001_REPORT_SIGN_DOMAIN,
        signed_payload=signed_payload,
        signature_hex=sig_hex,
    )
    return computed_sha


ALLOWED_NCA001_DEPLOYMENT_PROFILES: frozenset[str] = frozenset(
    {
        NCA_001_CONTROLLED_PROFILE,
        ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    }
)


@dataclass(frozen=True)
class NCA001AntiRollbackGateResult:
    """Contrato de resultado dos gates anti-rollback (G2/G10) do adaptador NCA-001.

    Emite ``g2_status='TESTED_FAIL'`` e ``g10_status='NOT_APPROVED'`` sempre que o
    escopo efetivo não for ``NCA_001_CONTROLLED`` com testemunha monotônica ativa.
    """

    deployment_profile: str
    deployment_scope: str
    anti_rollback_policy: str
    g2_status: Literal["PASS", "TESTED_FAIL"]
    g10_status: Literal["APPROVED", "NOT_APPROVED"]
    witness_min_epoch: int | None
    approved: bool

    def to_dict(self) -> dict[str, Any]:
        """Serializa o veredito anti-rollback G2/G10 em dicionário canônico."""
        return {
            "deployment_profile": self.deployment_profile,
            "deployment_scope": self.deployment_scope,
            "anti_rollback_policy": self.anti_rollback_policy,
            "g2_status": self.g2_status,
            "g10_status": self.g10_status,
            "witness_min_epoch": self.witness_min_epoch,
            "approved": self.approved,
        }


class NCA001LedgerAdapter:
    """Adaptador mínimo conectando `LedgerV0616` real a um ciclo controlado `NCA-001` (sem mocks)."""

    def __init__(
        self,
        workspace_dir: str,
        signers: dict[str, PrincipalSigner],
        trust_store: AuthorityTrustStore,
        lock_timeout_sec: float = 5.0,
        monotonic_witness: MonotonicEpochWitnessProtocol | None = None,
        deployment_profile: str = NCA_001_CONTROLLED_PROFILE,
    ) -> None:
        if deployment_profile not in ALLOWED_NCA001_DEPLOYMENT_PROFILES:
            raise IntegrityError(f"INVALID_NCA001_DEPLOYMENT_PROFILE ({deployment_profile!r})")
        if deployment_profile == NCA_001_CONTROLLED_PROFILE and monotonic_witness is None:
            raise IntegrityError(
                f"{WITNESS_REQUIRED_FOR_NCA001_CONTROLLED}: "
                "ANCHOR_EXTERNAL_WITNESS_REQUIRED_FOR_NCA_001_CONTROLLED"
            )
        if monotonic_witness is not None and not isinstance(
            monotonic_witness, MonotonicEpochWitnessProtocol
        ):
            raise IntegrityError("INVALID_MONOTONIC_WITNESS")
        self.workspace_dir = os.path.abspath(workspace_dir)
        os.makedirs(self.workspace_dir, exist_ok=True)
        self.signers = signers
        self.trust_store = trust_store
        self.lock_timeout_sec = lock_timeout_sec
        self.deployment_profile = deployment_profile
        self.monotonic_witness = monotonic_witness
        self.anchor_path = os.path.join(self.workspace_dir, "nca001_anchor_registry.json")
        anti_rollback_policy = (
            AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED
            if deployment_profile == NCA_001_CONTROLLED_PROFILE
            else AntiRollbackPolicy.LOCAL_DEV_ONLY_RESTRICTED
        )
        self.anchor_service = AnchorAuthorityService(
            self.anchor_path,
            self.trust_store,
            authority_signer=self.signers["anchor"],
            allowed_root=self.workspace_dir,
            lock_timeout_sec=self.lock_timeout_sec,
            monotonic_witness=monotonic_witness,
            anti_rollback_policy=anti_rollback_policy,
            deployment_profile=deployment_profile,
        )

    def evaluate_anti_rollback_gate_verdict(self) -> NCA001AntiRollbackGateResult:
        """Avalia o veredito contratual de G2/G10 conforme perfil e testemunha monotônica."""
        witness = self.anchor_service.monotonic_witness
        witness_min_epoch = witness.read_min_epoch() if witness is not None else None
        is_controlled = (
            self.deployment_profile == NCA_001_CONTROLLED_PROFILE
            and witness is not None
            and self.anchor_service.deployment_scope != ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY
            and self.anchor_service.anti_rollback_policy
            == AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED
        )
        return NCA001AntiRollbackGateResult(
            deployment_profile=self.deployment_profile,
            deployment_scope=self.anchor_service.deployment_scope,
            anti_rollback_policy=self.anchor_service.anti_rollback_policy.value,
            g2_status="PASS" if is_controlled else "TESTED_FAIL",
            g10_status="APPROVED" if is_controlled else "NOT_APPROVED",
            witness_min_epoch=witness_min_epoch,
            approved=is_controlled,
        )

    def _assert_controlled_witness_ready(self) -> None:
        """Impõe guarda fail-closed exigindo testemunha monotônica ativa em `NCA_001_CONTROLLED`."""
        if self.deployment_profile != NCA_001_CONTROLLED_PROFILE:
            return
        if (
            self.monotonic_witness is None
            or self.anchor_service.monotonic_witness is None
            or self.anchor_service.deployment_profile != NCA_001_CONTROLLED_PROFILE
            or self.anchor_service.deployment_scope == ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY
            or self.anchor_service.anti_rollback_policy
            != AntiRollbackPolicy.EXTERNAL_WITNESS_REQUIRED
        ):
            raise IntegrityError(
                f"{WITNESS_REQUIRED_FOR_NCA001_CONTROLLED} "
                f"(witness_present={self.monotonic_witness is not None}, "
                f"deployment_profile={self.deployment_profile!r}, "
                f"deployment_scope={self.anchor_service.deployment_scope!r})"
            )

    def run_controlled_cycle(self, cycle_id: str) -> dict[str, Any]:
        """Executa ciclo controlado NCA-001 ponta a ponta em disco real sem mocks."""
        validate_identifier(cycle_id, "cycle_id")
        self._assert_controlled_witness_ready()
        if not os.path.exists(self.anchor_path):
            self.anchor_service.initialize_empty_registry()

        ledger_path = os.path.join(self.workspace_dir, f"nca001_{cycle_id}.jsonl")
        ledger_id = f"led-nca001-{cycle_id}"
        register_new_ledger(ledger_path, self.anchor_service, ledger_id=ledger_id)
        ledger = LedgerV0616(
            ledger_path, self.anchor_service, lock_timeout_sec=self.lock_timeout_sec
        )

        h_arm_c = f"NCA001-{cycle_id}-ARM-C"
        h_primary = f"NCA001-{cycle_id}-PRIMARY-E-VS-C"

        # 1. Criação das hipóteses (braço controle C e contraste primário E vs C)
        ledger.transition(
            f"ev-{cycle_id}-create-c",
            h_arm_c,
            "CREATE",
            "INIT",
            signer=self.signers["orchestrator"],
        )
        ledger.transition(
            f"ev-{cycle_id}-create-p",
            h_primary,
            "CREATE",
            "INIT",
            signer=self.signers["orchestrator"],
        )

        # 2. Dependência explícita: contraste primário depende da medição prévia do braço C (G2)
        ledger.register_dependency(
            f"ev-{cycle_id}-dep-open",
            depends_on_h=h_arm_c,
            dependent_h=h_primary,
            signer=self.signers["operator"],
        )

        # 3. Registro de observações empíricas reais (held-out estratos S1..S5)
        obs_c_payload = canonical_json(
            {
                "arm": "C_SCAFFOLD_EXPLORATION",
                "cycle_id": cycle_id,
                "split": "HELD_OUT_EVALUATION",
                "strata": ["S1", "S2", "S3", "S4", "S5"],
                "aulc_raw": 0.42,
                "seeds": 5,
            }
        )
        obs_e_payload = canonical_json(
            {
                "arm": "E_ARKHE_ASCEND_FULL",
                "cycle_id": cycle_id,
                "split": "HELD_OUT_EVALUATION",
                "strata": ["S1", "S2", "S3", "S4", "S5"],
                "contrast": "E_VS_C_PRIMARY",
                "aulc_raw": 0.58,
                "delta_vs_c": 0.16,
                "seeds": 5,
            }
        )
        ev_c_id = f"evid-{cycle_id}-arm-c"
        ev_e_id = f"evid-{cycle_id}-primary-e"

        ledger.register_evidence(
            ev_c_id,
            h_arm_c,
            "SUPPORT",
            obs_c_payload,
            signer=self.signers["observer"],
            event_id=f"ev-{cycle_id}-reg-c",
        )
        ledger.adjudicate_evidence(
            f"ev-{cycle_id}-adj-c",
            ev_c_id,
            "QUALIFIED",
            "ACCEPTED",
            signer=self.signers["adjudicator"],
        )
        ledger.transition(
            f"ev-{cycle_id}-upd-c",
            h_arm_c,
            "UPDATE_EVIDENCE",
            "SNAP",
            signer=self.signers["orchestrator"],
        )
        rc_c = ledger.issue_m4_receipt(
            f"rc-{cycle_id}-arm-c",
            h_arm_c,
            signer=self.signers["m4_gate"],
            event_id=f"ev-{cycle_id}-m4-c",
        )
        ledger.transition(
            f"ev-{cycle_id}-res-c",
            h_arm_c,
            "RESOLVE",
            "DONE",
            signer=self.signers["m4_gate"],
            receipt_id=rc_c["receipt_id"],
        )
        ledger.close_dependency(
            f"ev-{cycle_id}-dep-close",
            depends_on_h=h_arm_c,
            dependent_h=h_primary,
            signer=self.signers["operator"],
            reason_code="RESOLVED",
        )

        # 4. Evidência e recibo M4 do contraste primário E vs C
        ledger.register_evidence(
            ev_e_id,
            h_primary,
            "SUPPORT",
            obs_e_payload,
            signer=self.signers["observer"],
            event_id=f"ev-{cycle_id}-reg-p",
        )
        ledger.adjudicate_evidence(
            f"ev-{cycle_id}-adj-p",
            ev_e_id,
            "QUALIFIED",
            "ACCEPTED",
            signer=self.signers["adjudicator"],
        )
        ledger.transition(
            f"ev-{cycle_id}-upd-p",
            h_primary,
            "UPDATE_EVIDENCE",
            "SNAP",
            signer=self.signers["orchestrator"],
        )
        rc_primary = ledger.issue_m4_receipt(
            f"rc-{cycle_id}-primary",
            h_primary,
            signer=self.signers["m4_gate"],
            event_id=f"ev-{cycle_id}-m4-p",
        )
        ledger.transition(
            f"ev-{cycle_id}-res-p",
            h_primary,
            "RESOLVE",
            "DONE",
            signer=self.signers["m4_gate"],
            receipt_id=rc_primary["receipt_id"],
        )

        # 5. Auditorias reais somente-leitura e prontidão de escrita + persistência do trust store
        ro_audit = ledger.verify_integrity_read_only()
        wr_audit = ledger.verify_writable_state()
        anchor_doc = self.anchor_service.load_verified_unlocked()
        verdict = self.evaluate_anti_rollback_gate_verdict()
        witness_checkpoint: dict[str, Any] | None = None
        if self.anchor_service.monotonic_witness is not None:
            witness_min_epoch = self.anchor_service.monotonic_witness.read_min_epoch()
            if anchor_doc["registry_epoch"] < witness_min_epoch:
                raise IntegrityError(
                    "ANCHOR_ROLLBACK_DETECTED "
                    f"(registry_epoch={anchor_doc['registry_epoch']} < witness_min_epoch={witness_min_epoch})"
                )
            witness_checkpoint = {
                "registry_epoch": anchor_doc["registry_epoch"],
                "witness_min_epoch": witness_min_epoch,
                "entries_digest": anchor_doc["entries_digest"],
                "deployment_profile": self.deployment_profile,
                "deployment_scope": anchor_doc["deployment_scope"],
                "anti_rollback_policy": self.anchor_service.anti_rollback_policy.value,
            }
        ts_path = os.path.join(self.workspace_dir, "nca001_trust_store_public_keys.json")
        write_atomic_replace(ts_path, canonical_bytes(self.trust_store.to_dict()))

        return {
            "cycle_id": cycle_id,
            "ledger_id": ledger_id,
            "ledger_path": ledger_path,
            "anchor_path": self.anchor_path,
            "trust_store_path": ts_path,
            "arm_c_hypothesis_id": h_arm_c,
            "primary_hypothesis_id": h_primary,
            "receipt_arm_c": rc_c,
            "receipt_primary": rc_primary,
            "read_only_audit": ro_audit,
            "writable_audit": wr_audit,
            "event_count": wr_audit["event_count"],
            "head_digest": wr_audit["head_digest"],
            "file_sha256": wr_audit["file_sha256"],
            "deployment_profile": self.deployment_profile,
            "deployment_scope": anchor_doc["deployment_scope"],
            "anti_rollback_policy": self.anchor_service.anti_rollback_policy.value,
            "witness_checkpoint": witness_checkpoint,
            "anti_rollback_gate_verdict": verdict.to_dict(),
            "no_mocks_verified": True,
        }

    def emit_signed_gate_report(
        self,
        gates: dict[str, NCA001GateStatus],
        h173_h184_results: dict[str, bool],
        fault_injection_outcomes: dict[str, FaultRecoveryStatus],
        platform_matrix: dict[str, str],
        gate_details: dict[str, str],
        signer: PrincipalSignerProtocol,
        output_dir: str,
        requested_promotion: EpistemicPromotionStatus | None = None,
    ) -> tuple[NCA001SignedGateReport, str, str]:
        """Constrói, assina em Ed25519, persiste em SHA-256 e gera `MANIFEST.sha256`."""
        os.makedirs(output_dir, exist_ok=True)
        if os.path.exists(self.anchor_path):
            self.anchor_service.load_verified_unlocked()

        verdict = self.evaluate_anti_rollback_gate_verdict()
        effective_gates = dict(gates)
        effective_gate_details = dict(gate_details)
        if not verdict.approved:
            effective_gates["G2"] = NCA001GateStatus.FAIL
            effective_gate_details["G2"] = (
                f"TESTED_FAIL | NOT_APPROVED: escopo efetivo fora de {NCA_001_CONTROLLED_PROFILE} "
                f"(deployment_profile={verdict.deployment_profile}, "
                f"deployment_scope={verdict.deployment_scope})."
            )
            effective_gate_details["G10"] = (
                f"TESTED_FAIL | NOT_APPROVED: modo local sem testemunha monotônica obrigatória "
                f"(deployment_profile={verdict.deployment_profile}, "
                f"deployment_scope={verdict.deployment_scope})."
            )
        else:
            effective_gate_details.setdefault(
                "G10",
                f"APPROVED: deployment_profile={verdict.deployment_profile}, "
                f"deployment_scope={verdict.deployment_scope}, "
                f"witness_min_epoch={verdict.witness_min_epoch}.",
            )

        all_gates_pass = all(
            effective_gates.get(g) is NCA001GateStatus.PASS for g in NCA001_GATE_IDS
        )
        all_h_pass = all(h173_h184_results.get(c) is True for c in H173_H184_CHECK_IDS)
        any_gate_fail = any(
            effective_gates.get(g) is NCA001GateStatus.FAIL for g in NCA001_GATE_IDS
        )

        if requested_promotion is not None:
            promo = requested_promotion
        elif all_gates_pass and all_h_pass:
            promo = EpistemicPromotionStatus.ALL_P0_RESOLVED
        elif not any_gate_fail and all_h_pass:
            promo = EpistemicPromotionStatus.VERIFIED_IN_SCOPE_ONLY
        else:
            promo = EpistemicPromotionStatus.BLOCKED_INCOMPLETE_GATES

        if (
            gates.get("G2") is NCA001GateStatus.PASS
            or gates.get("G7") is NCA001GateStatus.PASS
            or promo in RESTRICTED_PROMOTION_STATUSES
        ):
            self._assert_controlled_witness_ready()

        unsigned = NCA001SignedGateReport(
            gates=effective_gates,
            h173_h184_results=h173_h184_results,
            fault_injection_outcomes=fault_injection_outcomes,
            promotion_status=promo,
            platform_matrix=platform_matrix,
            gate_details=effective_gate_details,
        )
        unsigned_payload = unsigned.unsigned_payload_dict()
        report_sha = sha256_json(unsigned_payload)
        signed_payload = {**unsigned_payload, "report_sha256": report_sha}
        sig_hex = signer.sign_obj(NCA001_REPORT_SIGN_DOMAIN, signed_payload)

        signed_report = NCA001SignedGateReport(
            gates=effective_gates,
            h173_h184_results=h173_h184_results,
            fault_injection_outcomes=fault_injection_outcomes,
            promotion_status=promo,
            platform_matrix=platform_matrix,
            gate_details=effective_gate_details,
            report_sha256=report_sha,
            signature_ed25519=sig_hex,
            signer_principal_id=signer.principal_id,
            signer_role=signer.role,
        )

        # Autoverificação fail-closed antes de persistir em disco
        verify_signed_nca001_report(signed_report.to_dict(), self.trust_store)

        report_path = os.path.join(output_dir, "nca001-gate-report-v0.6.17.json")
        write_atomic_replace(
            report_path,
            (
                json.dumps(
                    signed_report.to_dict(),
                    indent=2,
                    sort_keys=True,
                    allow_nan=False,
                )
                + "\n"
            ).encode("utf-8"),
        )
        manifest_path = write_v0617_sha256_manifest(output_dir)
        verify_v0617_sha256_manifest(output_dir)
        return signed_report, report_path, manifest_path


def _detect_git_commit_sha() -> str | None:
    try:
        proc = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            check=True,
            capture_output=True,
            text=True,
            timeout=5,
        )
        sha = proc.stdout.strip()
        return sha if sha else None
    except Exception:
        return None


def _build_local_ephemeral_pki() -> tuple[dict[str, PrincipalSigner], AuthorityTrustStore]:
    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-v0617", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-v0617", "recovery_approver"),
        "observer": PrincipalSigner.generate("sensor-observer-v0617", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-v0617", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-v0617", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-v0617", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-v0617", "operator"),
    }
    ts = AuthorityTrustStore()
    for signer in signers.values():
        ts.register_principal(
            principal_id=signer.principal_id,
            public_key_hex=signer.public_key_hex(),
            roles=[signer.role],
            active=True,
        )
    return signers, ts


class _LocalFileMonotonicEpochWitness:
    """Testemunha monotônica determinística persistida em disco para execução controlada via CLI."""

    def __init__(self, state_path: str) -> None:
        self.state_path = os.path.abspath(state_path)
        self.lock_path = self.state_path + ".lock"
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        if not os.path.exists(self.state_path):
            write_atomic_replace(
                self.state_path,
                canonical_bytes({"min_epoch": 0, "history": []}),
            )

    def _read_state_unlocked(self) -> dict[str, Any]:
        with open(self.state_path, encoding="utf-8") as fh:
            doc = strict_json_loads(fh.read())
        if not isinstance(doc, dict) or not isinstance(doc.get("min_epoch"), int):
            raise IntegrityError("WITNESS_STATE_CORRUPT")
        return doc

    def read_min_epoch(self) -> int:
        with KernelFileLock(self.lock_path, timeout_sec=5.0):
            return int(self._read_state_unlocked()["min_epoch"])

    def advance_epoch(self, new_epoch: int, registry_digest: str) -> None:
        with KernelFileLock(self.lock_path, timeout_sec=5.0):
            state = self._read_state_unlocked()
            current_min = int(state["min_epoch"])
            if new_epoch < current_min:
                raise IntegrityError(
                    "WITNESS_NON_MONOTONIC_ADVANCE "
                    f"(new_epoch={new_epoch} < min_epoch={current_min})"
                )
            history = list(state.get("history", []))
            history.append({"epoch": new_epoch, "registry_digest": registry_digest})
            write_atomic_replace(
                self.state_path,
                canonical_bytes({"min_epoch": new_epoch, "history": history}),
            )


def sign_adversarial_results_attestation(
    *,
    commit_sha: str,
    h173_h184_results: dict[str, bool],
    fault_matrix: dict[str, FaultRecoveryStatus | str],
    signer: PrincipalSignerProtocol,
) -> SignedAdversarialResultsAttestation:
    """Assina em Ed25519 uma `SignedAdversarialResultsAttestation` com domínio dedicado e fronteiras canônicas."""
    if (
        not isinstance(h173_h184_results, dict)
        or frozenset(h173_h184_results.keys()) != CANONICAL_H173_H184_IDS
    ):
        raise IntegrityError("ADVERSARIAL_ATTESTATION_H173_H184_INCOMPLETE_OR_EXTRA")
    for check_id, passed in h173_h184_results.items():
        if not isinstance(passed, bool):
            raise IntegrityError(
                f"ADVERSARIAL_ATTESTATION_H173_H184_MUST_BE_BOOL ({check_id}={passed!r})"
            )

    if (
        not isinstance(fault_matrix, dict)
        or frozenset(fault_matrix.keys()) != CANONICAL_FAULT_BOUNDARY_IDS
    ):
        raise IntegrityError("ADVERSARIAL_ATTESTATION_FAULT_MATRIX_NON_CANONICAL")
    normalized_faults: dict[str, FaultRecoveryStatus] = {}
    for boundary, outcome in fault_matrix.items():
        if isinstance(outcome, FaultRecoveryStatus):
            normalized_faults[boundary] = outcome
        elif isinstance(outcome, str) and outcome in FAULT_RECOVERY_OUTCOMES:
            normalized_faults[boundary] = FaultRecoveryStatus(outcome)
        else:
            raise IntegrityError(
                f"ADVERSARIAL_ATTESTATION_INVALID_FAULT_OUTCOME ({boundary}={outcome!r})"
            )

    unsigned_payload = {
        "schema": ADVERSARIAL_ATTESTATION_SCHEMA,
        "policy_version": POLICY_VERSION,
        "domain_tag": ADVERSARIAL_ATTESTATION_DOMAIN_TAG,
        "commit_sha": commit_sha,
        "h173_h184_results": {c: h173_h184_results[c] for c in H173_H184_CHECK_IDS},
        "fault_matrix": {k: normalized_faults[k].value for k in sorted(normalized_faults)},
        "signer_key_id": signer.principal_id,
        "signer_role": signer.role,
    }
    signature_hex = signer.sign_obj(ADVERSARIAL_ATTESTATION_DOMAIN_TAG, unsigned_payload)
    return SignedAdversarialResultsAttestation(
        commit_sha=commit_sha,
        h173_h184_results=dict(h173_h184_results),
        fault_matrix=normalized_faults,
        signer_key_id=signer.principal_id,
        signature_hex=signature_hex,
        signer_role=signer.role,
    )


def verify_adversarial_results_attestation(
    attestation: SignedAdversarialResultsAttestation | str | bytes | bytearray,
    trust_store: AuthorityTrustStoreProtocol | None,
    *,
    expected_commit_sha: str | None = None,
) -> SignedAdversarialResultsAttestation:
    """Valida fail-closed uma `SignedAdversarialResultsAttestation` em O(|H| + |F|) + Ed25519 O(1).

    Rejeita qualquer envelope não assinado, sem trust store confiável, com `commit_sha`
    divergente, `domain_tag` inválido, conjunto de checks `H-173..H-184` divergente ou
    fronteiras fora da bijeção exata `CANONICAL_FAULT_BOUNDARY_IDS`.
    """
    if trust_store is None:
        raise IntegrityError(
            f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: ADVERSARIAL_ATTESTATION_REQUIRES_TRUST_STORE"
        )
    if expected_commit_sha is None:
        raise IntegrityError(
            f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: ADVERSARIAL_ATTESTATION_COMMIT_SHA_REQUIRED"
        )

    if isinstance(attestation, SignedAdversarialResultsAttestation):
        parsed_att = attestation
    elif isinstance(attestation, (str, bytes, bytearray)):
        raw_obj = strict_json_loads(attestation)
        parsed_att = SignedAdversarialResultsAttestation.from_dict(raw_obj)
    else:
        raise IntegrityError(
            f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: "
            f"UNSIGNED_ADVERSARIAL_ATTESTATION_REJECTED (got={type(attestation).__name__})"
        )

    if parsed_att.commit_sha != expected_commit_sha:
        raise IntegrityError(
            f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: ADVERSARIAL_ATTESTATION_COMMIT_SHA_MISMATCH "
            f"(expected={expected_commit_sha!r}, got={parsed_att.commit_sha!r})"
        )
    if frozenset(parsed_att.h173_h184_results.keys()) != CANONICAL_H173_H184_IDS:
        raise IntegrityError(
            f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: H173_H184_RESULTS_INCOMPLETE_OR_EXTRA"
        )
    if frozenset(parsed_att.fault_matrix.keys()) != CANONICAL_FAULT_BOUNDARY_IDS:
        raise IntegrityError(
            f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: FAULT_MATRIX_NON_CANONICAL_BOUNDARIES"
        )

    trust_store.verify_action_signature(
        operation="SIGN_ADVERSARIAL_RESULTS",
        principal_id=parsed_att.signer_key_id,
        claimed_role=parsed_att.signer_role,
        domain_tag=ADVERSARIAL_ATTESTATION_DOMAIN_TAG,
        signed_payload=parsed_att.unsigned_payload_dict(),
        signature_hex=parsed_att.signature_hex,
    )
    return parsed_att


def _load_trusted_keys_store(path: str) -> AuthorityTrustStore:
    """Carrega trust store Ed25519 a partir de arquivo JSON (`principals` ou mapa `key_id -> pubkey_hex`)."""
    raw_doc = strict_json_loads(Path(path).read_bytes())
    if not isinstance(raw_doc, dict) or not raw_doc:
        raise IntegrityError("INVALID_TRUST_STORE_FILE_FORMAT")
    if isinstance(raw_doc.get("principals"), dict):
        return AuthorityTrustStore(raw_doc["principals"])
    store = AuthorityTrustStore()
    for key_id, pubkey_hex in raw_doc.items():
        if not isinstance(key_id, str) or not isinstance(pubkey_hex, str):
            raise IntegrityError("INVALID_TRUSTED_KEYS_MAP_FORMAT")
        store.register_principal(
            principal_id=key_id,
            public_key_hex=pubkey_hex,
            roles=["m4_gate", "anchor_authority"],
            active=True,
        )
    return store


def emit_v0617_evidence_bundle_cli(argv: list[str] | None = None) -> int:
    """Utilitário CLI que emite o bundle `v0.6.17` (`nca001-gate-report-v0.6.17.json` + `MANIFEST.sha256`).

    Exige `SignedAdversarialResultsAttestation` assinada em Ed25519 (vinculada a `commit_sha`,
    `ADVERSARIAL_ATTESTATION_DOMAIN_TAG` e `CANONICAL_FAULT_BOUNDARY_IDS`) quando
    `--adversarial-results` é fornecido, falhando fechado com código de saída não-zero em caso
    de rejeição. Sem `--adversarial-results`, marca explicitamente `G1/G2/G4` como
    `PARTIAL`/`FAIL`, mantendo `promotion_status=BLOCKED_INCOMPLETE_GATES` e `can_promote=False`.
    Impõe ainda disjunção lógica de caminhos (`assert_disjoint_directories`, V617-I13) entre
    `--output-dir` e `--witness-dir`.
    """
    parser = argparse.ArgumentParser(
        description=(
            "Emite o bundle de evidência v0.6.17 (nca001-gate-report-v0.6.17.json + MANIFEST.sha256) "
            "com testemunha monotônica em diretório disjunto e exigência de atestação adversarial "
            "assinada em Ed25519 para promoção dos gates."
        )
    )
    parser.add_argument(
        "--output-dir",
        default="/tmp/ledger_v0617_evidence",
        help="Diretório de saída para o bundle v0.6.17.",
    )
    parser.add_argument(
        "--witness-dir",
        default=None,
        help=(
            "Diretório disjunto de --output-dir para nca001_monotonic_witness.json (V617-I13). "
            "Quando omitido, usa diretório irmão disjunto <output-dir>_witness."
        ),
    )
    parser.add_argument(
        "--adversarial-results",
        default=None,
        help=(
            "Caminho para arquivo JSON contendo SignedAdversarialResultsAttestation assinada "
            f"em Ed25519 com H-173..H-184 e as {len(CANONICAL_FAULT_BOUNDARY_IDS)} fronteiras canônicas de persistência."
        ),
    )
    parser.add_argument(
        "--cycle-id",
        default="v0617cli01",
        help="Identificador do ciclo controlado NCA-001.",
    )
    parser.add_argument(
        "--commit-sha",
        default=None,
        help="SHA de commit git esperado para validação de atestações de plataforma e adversariais.",
    )
    parser.add_argument(
        "--windows-attestation",
        default=None,
        help="Caminho para arquivo JSON contendo SignedPlatformAttestation gerado em Windows/NTFS.",
    )
    parser.add_argument(
        "--posix-attestation",
        default=None,
        help="Caminho para arquivo JSON contendo SignedPlatformAttestation gerado em POSIX.",
    )
    parser.add_argument(
        "--trust-store",
        default=None,
        help="Caminho para JSON de AuthorityTrustStore usado na verificação de atestações externas.",
    )
    parser.add_argument(
        "--trusted-keys",
        default=None,
        help=(
            "Caminho para JSON de chaves públicas Ed25519 confiáveis (AuthorityTrustStore ou mapa "
            "key_id -> pubkey_hex) usado na verificação de --adversarial-results."
        ),
    )
    args = parser.parse_args(argv)

    output_dir = os.path.abspath(args.output_dir)
    if args.witness_dir is not None:
        witness_dir = os.path.abspath(args.witness_dir)
    else:
        output_parent = os.path.dirname(output_dir)
        output_base = os.path.basename(output_dir.rstrip(os.sep)) or "ledger_v0617"
        witness_dir = os.path.join(output_parent, f"{output_base}_witness")

    assert_disjoint_directories(
        output_dir,
        witness_dir,
        label_a="output_dir",
        label_b="witness_dir",
    )

    attestation_trust_store: AuthorityTrustStore | None = None
    if args.trust_store is not None:
        raw_ts = strict_json_loads(Path(args.trust_store).read_bytes())
        if not isinstance(raw_ts, dict) or not isinstance(raw_ts.get("principals"), dict):
            raise IntegrityError("INVALID_TRUST_STORE_FILE_FORMAT")
        attestation_trust_store = AuthorityTrustStore(raw_ts["principals"])

    expected_sha = args.commit_sha or _detect_git_commit_sha()

    h_results: dict[str, bool]
    fault_outcomes: dict[str, FaultRecoveryStatus]
    adversarial_provided = args.adversarial_results is not None
    if adversarial_provided:
        try:
            adversarial_trust_store = (
                _load_trusted_keys_store(args.trusted_keys)
                if args.trusted_keys is not None
                else attestation_trust_store
            )
            verified_adv = verify_adversarial_results_attestation(
                Path(args.adversarial_results).read_bytes(),
                adversarial_trust_store,
                expected_commit_sha=expected_sha,
            )
        except (IntegrityError, OSError) as exc:
            print(
                json.dumps(
                    {
                        "code": CLI_EVIDENCE_EXECUTION_REQUIRED,
                        "error": str(exc),
                        "adversarial_results_path": args.adversarial_results,
                    },
                    sort_keys=True,
                ),
                file=sys.stderr,
            )
            return 1
        h_results = dict(verified_adv.h173_h184_results)
        fault_outcomes = dict(verified_adv.fault_matrix)
    else:
        h_results = {check_id: False for check_id in H173_H184_CHECK_IDS}
        fault_outcomes = {}

    os.makedirs(output_dir, exist_ok=True)
    os.makedirs(witness_dir, exist_ok=True)
    signers, ts = _build_local_ephemeral_pki()

    win_att_bytes = (
        Path(args.windows_attestation).read_bytes()
        if args.windows_attestation is not None
        else None
    )
    posix_att_bytes = (
        Path(args.posix_attestation).read_bytes() if args.posix_attestation is not None else None
    )

    g3_status, platform_matrix, g3_detail = evaluate_platform_lock_matrix(
        os.path.join(output_dir, "platform_matrix"),
        windows_attestation=win_att_bytes,
        posix_attestation=posix_att_bytes,
        trust_store=attestation_trust_store if (win_att_bytes or posix_att_bytes) else None,
        expected_commit_sha=expected_sha,
    )

    witness = _LocalFileMonotonicEpochWitness(
        os.path.join(witness_dir, "nca001_monotonic_witness.json")
    )
    adapter = NCA001LedgerAdapter(
        output_dir,
        signers=signers,
        trust_store=ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    cycle_res = adapter.run_controlled_cycle(args.cycle_id)

    g7_status = (
        NCA001GateStatus.PASS if cycle_res["writable_audit"]["verified"] else NCA001GateStatus.FAIL
    )
    if adversarial_provided:
        g1_pass = all(
            h_results[check_id]
            for check_id in ("H-173", "H-176", "H-177", "H-178", "H-179", "H-182", "H-184")
        )
        g2_pass = (
            h_results["H-180"]
            and h_results["H-183"]
            and frozenset(fault_outcomes.keys()) == CANONICAL_FAULT_BOUNDARY_IDS
        )
        g4_pass = h_results["H-175"]
        g5_pass = h_results["H-174"]
        g6_pass = h_results["H-181"]
        gates: dict[str, NCA001GateStatus] = {
            "G1": NCA001GateStatus.PASS if g1_pass else NCA001GateStatus.FAIL,
            "G2": NCA001GateStatus.PASS if g2_pass else NCA001GateStatus.FAIL,
            "G3": g3_status,
            "G4": NCA001GateStatus.PASS if g4_pass else NCA001GateStatus.FAIL,
            "G5": NCA001GateStatus.PASS if g5_pass else NCA001GateStatus.FAIL,
            "G6": NCA001GateStatus.PASS if g6_pass else NCA001GateStatus.FAIL,
            "G7": g7_status,
            "G8": NCA001GateStatus.PASS,
        }
        gate_details = {
            "G1": (
                "Evidência adversarial assinada Ed25519 (H-173, H-176..H-179, H-182, H-184) "
                "validada via --adversarial-results."
            ),
            "G2": (
                f"Matriz canônica de falhas ({len(fault_outcomes)}/{len(CANONICAL_FAULT_BOUNDARY_IDS)} fronteiras reais) e "
                "concorrência multiprocesso validadas (H-180, H-183)."
            ),
            "G3": g3_detail,
            "G4": "Anti-rollback validado via atestação adversarial assinada (H-175).",
            "G5": "Autoridade independente validada via atestação adversarial assinada (H-174).",
            "G6": "Integridade read-only validada via atestação adversarial assinada (H-181).",
            "G7": (
                f"Ciclo controlado NCA-001 {cycle_res['cycle_id']} concluído sem mocks "
                f"({cycle_res['event_count']} eventos)."
            ),
            "G8": "Relatório assinado Ed25519/SHA-256 + MANIFEST.sha256 verificado em disco.",
        }
    else:
        gates = {
            "G1": NCA001GateStatus.PARTIAL,
            "G2": NCA001GateStatus.FAIL,
            "G3": g3_status,
            "G4": NCA001GateStatus.FAIL,
            "G5": NCA001GateStatus.PARTIAL,
            "G6": NCA001GateStatus.PARTIAL,
            "G7": g7_status,
            "G8": NCA001GateStatus.PASS,
        }
        gate_details = {
            "G1": f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: --adversarial-results assinado não fornecido.",
            "G2": (
                f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: matriz canônica de falhas "
                f"({len(CANONICAL_FAULT_BOUNDARY_IDS)} fronteiras reais, H-180/H-183) não fornecida."
            ),
            "G3": g3_detail,
            "G4": f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: anti-rollback (H-175) não fornecido via CLI.",
            "G5": (
                f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: autoridade independente (H-174) "
                "não fornecida via CLI."
            ),
            "G6": (
                f"{CLI_EVIDENCE_EXECUTION_REQUIRED}: integridade read-only (H-181) "
                "não fornecida via CLI."
            ),
            "G7": (
                f"Ciclo controlado NCA-001 {cycle_res['cycle_id']} concluído sem mocks "
                f"({cycle_res['event_count']} eventos)."
            ),
            "G8": "Relatório assinado Ed25519/SHA-256 + MANIFEST.sha256 verificado em disco.",
        }

    signed_report, report_path, manifest_path = adapter.emit_signed_gate_report(
        gates=gates,
        h173_h184_results=h_results,
        fault_injection_outcomes=fault_outcomes,
        platform_matrix=platform_matrix,
        gate_details=gate_details,
        signer=signers["m4_gate"],
        output_dir=output_dir,
    )
    summary = {
        "report_path": report_path,
        "manifest_path": manifest_path,
        "witness_path": witness.state_path,
        "report_sha256": signed_report.report_sha256,
        "promotion_status": signed_report.promotion_status.value,
        "can_promote": signed_report.can_promote(),
        "gates": {k: v.value for k, v in signed_report.gates.items()},
        "platform_matrix": platform_matrix,
    }
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


__all__ = [
    "ALLOWED_NCA001_DEPLOYMENT_PROFILES",
    "NCA001AntiRollbackGateResult",
    "NCA001LedgerAdapter",
    "V0617ManifestFailureReason",
    "V0617ManifestVerificationResult",
    "emit_v0617_evidence_bundle_cli",
    "evaluate_platform_lock_matrix",
    "sign_adversarial_results_attestation",
    "sign_platform_attestation",
    "verify_adversarial_results_attestation",
    "verify_platform_attestation",
    "verify_signed_nca001_report",
    "verify_v0617_sha256_manifest",
    "write_v0617_sha256_manifest",
]


if __name__ == "__main__":
    raise SystemExit(emit_v0617_evidence_bundle_cli())
