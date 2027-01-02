#!/usr/bin/env python3
"""Suíte consumidora da matriz verificável de homologação G0–G12 do LedgerV0616 (v0.6.17).

Valida integralmente (sem mocks de autoridade, trava ou persistência):
  - Disciplina epistêmica estrita:
    ``IMPLEMENTED != STATIC_VERIFIED != TESTED_PASS != HOMOLOGATED`` e
    ``READY_FOR_INTEGRATION_TESTING != INTEGRATION_TESTS_PASSED != HOMOLOGATED_WITH_SCOPE != FROZEN``;
    ``agi_status == "NOT_DEMONSTRATED"``.
  - Guardrail #1: bloqueio fail-closed de ``G12`` quando qualquer pré-requisito ``G0–G11``
    não está em ``TESTED_PASS``, rejeição de evidência declarada sem ``artifact_sha256``,
    bloqueio de fechamento sem qualquer campo obrigatório, ``NFS/SMB = NOT_ESTABLISHED``,
    exigência das 4 plataformas obrigatórias em ``G9``, rejeição de auto-aprovação em ``G12``
    e inspeção real do baseline de ``ledger_v0616`` em ``main``.
  - Compatibilidade com ``python -O`` (zero ``assert`` em ``homologation.py``) e agregação
    determinística ``O(G + E)``.
"""

from __future__ import annotations

import ast
import errno
import inspect
import os
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime import ledger_v0616 as ledger_pkg
from arkhe_runtime.ledger_v0616 import (
    ADVERSARIAL_CATALOG_IDS,
    ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    BENCHMARK_K1_K24_IDS,
    DEFAULT_MAX_JSON_BYTES,
    HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA,
    HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES,
    HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED,
    JSON_DOS_LIMIT_EXCEEDED,
    NCA_001_CONTROLLED_PROFILE,
    PLATFORM_J1_J12_IDS,
    SUITE_I_IMPLEMENTED_IDS,
    SUPPORTED_G9_REAL_FILESYSTEMS,
    AdversarialExecutionResult,
    AdversarialTestState,
    AuthorityTrustStore,
    BenchmarkCaseMetric,
    BenchmarkK1K24Report,
    IntegrityError,
    KernelFileLock,
    NCA001GateStatus,
    NCA001LedgerAdapter,
    PlatformCheckJResult,
    PlatformNativeProbeResult,
    PrincipalSigner,
    V0617ManifestVerificationResult,
    canonical_bytes,
    collect_native_platform_j_evidence,
    evaluate_adversarial_coverage,
    evaluate_platform_lock_matrix,
    run_benchmarks_k1_k24,
    sha256_json,
    sign_platform_attestation,
    strict_json_loads,
    verify_v0617_sha256_manifest,
    write_atomic_replace,
    write_v0617_sha256_manifest,
)
from arkhe_runtime.ledger_v0616 import adversarial_catalog as adv_mod
from arkhe_runtime.ledger_v0616 import homologation as hom_mod
from arkhe_runtime.ledger_v0616.homologation import (
    AGI_STATUS_NOT_DEMONSTRATED,
    ALL_CHECKLIST_IDS,
    ALL_GATE_IDS,
    CHECKLIST_CATALOG,
    G12_APPROVAL_SIGN_DOMAIN,
    GATE_CATALOG,
    HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING,
    HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH,
    MANIFEST_CATALOG,
    MANIFEST_ITEM_IDS,
    NETWORK_FS_SUPPORT_STATUS,
    PREREQUISITE_GATE_IDS,
    REQUIRED_CLOSING_EVIDENCE_FIELDS,
    REQUIRED_G9_PLATFORMS,
    ChecklistItemState,
    EvidenceRecord,
    G12ApprovalRecord,
    GateId,
    HomologationMatrixReport,
    PlatformDurabilityEvidence,
    ReleaseReadinessStatus,
    evaluate_homologation_matrix,
    inspect_ledger_v0616_baseline,
    sign_g12_approval,
    verify_g12_approval,
)

_COMMIT_SHA = "98f2aba7a1234567890abcdef1234567890abcdef"


def _sha(tag: str) -> str:
    return sha256_json({"tag": tag})


def _valid_evidence(
    gate_id: GateId,
    *,
    state: ChecklistItemState = ChecklistItemState.TESTED_PASS,
    suffix: str = "01",
) -> EvidenceRecord:
    desc = GATE_CATALOG[gate_id]
    return EvidenceRecord(
        evidence_id=f"ev-{gate_id.value.lower()}-{suffix}",
        gate_id=gate_id,
        claimed_state=state,
        artifact_sha256=_sha(f"{gate_id.value}-{suffix}"),
        artifact_path=f"artifacts/{gate_id.value.lower()}_{suffix}.json",
        commit_sha=_COMMIT_SHA,
        verifier_id="verificador-independente-ci",
        command=f"pytest -v -k {gate_id.value.lower()}",
        summary=f"Evidência verificada do gate {gate_id.value}.",
        checklist_id=desc.checklist_id,
        manifest_ids=desc.manifest_ids,
    )


def _make_real_pki() -> tuple[dict[str, PrincipalSigner], AuthorityTrustStore]:
    signers = {
        "anchor": PrincipalSigner.generate("hom-anchor-v0617", "anchor_authority"),
        "approver": PrincipalSigner.generate("hom-approver-v0617", "recovery_approver"),
        "observer": PrincipalSigner.generate("hom-observer-v0617", "observer"),
        "adjudicator": PrincipalSigner.generate("hom-adjudicator-v0617", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("hom-m4-gate-v0617", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("hom-orchestrator-v0617", "orchestrator"),
        "operator": PrincipalSigner.generate("hom-operator-v0617", "operator"),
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


_DEFAULT_SIGNERS, _DEFAULT_TRUST_STORE = _make_real_pki()


def _signed_g9_platform(
    plat: str,
    *,
    state: ChecklistItemState = ChecklistItemState.TESTED_PASS,
    signer: PrincipalSigner | None = None,
    commit_sha: str = _COMMIT_SHA,
    passed: bool = True,
) -> PlatformDurabilityEvidence:
    artifact_sha = _sha(f"g9-{plat}")
    att_signer = signer or _DEFAULT_SIGNERS["m4_gate"]
    att = sign_platform_attestation(
        os_name="nt" if plat == "windows_ntfs" else "posix",
        platform_info=f"Runner-{plat}",
        commit_sha=commit_sha,
        executed=True,
        passed=passed,
        lock_probe_sha256=artifact_sha,
        signer=att_signer,
    )
    return PlatformDurabilityEvidence(
        platform_id=plat,
        state=state,
        artifact_sha256=artifact_sha,
        commit_sha=commit_sha,
        verifier_id=f"runner-{plat}",
        notes=f"Durabilidade e trava verificadas em {plat}.",
        signed_attestation=att,
    )


def _all_four_g9_platforms(
    *,
    signer: PrincipalSigner | None = None,
    commit_sha: str = _COMMIT_SHA,
) -> list[PlatformDurabilityEvidence]:
    return [
        _signed_g9_platform(plat, signer=signer, commit_sha=commit_sha)
        for plat in REQUIRED_G9_PLATFORMS
    ]


def _all_prereq_passing_evidence() -> list[EvidenceRecord]:
    return [_valid_evidence(gid) for gid in PREREQUISITE_GATE_IDS]


def _valid_independent_g12_approval(
    *,
    approved_for_freeze: bool = False,
    signer: PrincipalSigner | None = None,
    commit_sha: str = _COMMIT_SHA,
) -> G12ApprovalRecord:
    approver_signer = signer or _DEFAULT_SIGNERS["approver"]
    return sign_g12_approval(
        author_id="autora-engenharia",
        executor_id="executor-ci-dedicado",
        scope_statement=(
            "Escopo restrito ao LedgerV0616 em filesystems locais suportados; "
            "NFS/SMB = NOT_ESTABLISHED; AGI = NOT_DEMONSTRATED."
        ),
        artifact_sha256=_sha("g12-approval"),
        commit_sha=commit_sha,
        signer=approver_signer,
        approved_for_freeze=approved_for_freeze,
    )


class _DiskMonotonicEpochWitness:
    """Testemunha monotônica real em disco (sem mock) para validação de NCA001LedgerAdapter."""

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
                raise IntegrityError("WITNESS_NON_MONOTONIC_ADVANCE")
            history = list(state.get("history", []))
            history.append({"epoch": new_epoch, "registry_digest": registry_digest})
            write_atomic_replace(
                self.state_path,
                canonical_bytes({"min_epoch": new_epoch, "history": history}),
            )


# ---------------------------------------------------------------------------
# Guardrail #1 — Testes consumidores obrigatórios
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("failing_gate", PREREQUISITE_GATE_IDS)
@pytest.mark.parametrize(
    "non_pass_state",
    [
        ChecklistItemState.IMPLEMENTED,
        ChecklistItemState.STATIC_VERIFIED,
        ChecklistItemState.PARTIAL,
        ChecklistItemState.NOT_STARTED,
        ChecklistItemState.TESTED_FAIL,
    ],
)
def test_homologation_matrix_blocks_g12_when_any_prerequisite_gate_not_tested_pass(
    failing_gate: GateId,
    non_pass_state: ChecklistItemState,
) -> None:
    """Guardrail #1: qualquer pré-requisito G0–G11 fora de TESTED_PASS bloqueia G12 e FROZEN."""
    evidence = [
        _valid_evidence(
            gid, state=non_pass_state if gid is failing_gate else ChecklistItemState.TESTED_PASS
        )
        for gid in PREREQUISITE_GATE_IDS
    ]
    g9_platforms = (
        [
            PlatformDurabilityEvidence(
                platform_id=plat,
                state=non_pass_state if plat == "windows_ntfs" else ChecklistItemState.TESTED_PASS,
                artifact_sha256=_sha(f"g9-{plat}"),
                commit_sha=_COMMIT_SHA,
                verifier_id=f"runner-{plat}",
            )
            for plat in REQUIRED_G9_PLATFORMS
        ]
        if failing_gate is GateId.G9
        else _all_four_g9_platforms()
    )

    report = evaluate_homologation_matrix(
        evidence,
        g9_platforms=g9_platforms,
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=_DEFAULT_TRUST_STORE,
    )

    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert report.readiness_status not in {
        ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE,
        ReleaseReadinessStatus.FROZEN,
    }
    assert any(
        reason.startswith("G12_BLOCKED_PREREQUISITE_NOT_TESTED_PASS:")
        and failing_gate.value in reason
        for reason in report.gates[GateId.G12].blocking_reasons
    )
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_rejects_declared_only_evidence_without_artifact_sha256() -> None:
    """Guardrail #1: evidência declarada sem artifact_sha256 válido é rejeitada fail-closed."""
    evidence = _all_prereq_passing_evidence()
    # Substitui G4 por evidência declarada sem artifact_sha256
    evidence = [rec for rec in evidence if rec.gate_id is not GateId.G4]
    evidence.append(
        EvidenceRecord(
            evidence_id="ev-g4-declared-only",
            gate_id=GateId.G4,
            claimed_state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=None,
            artifact_path="artifacts/g4_declared.json",
            commit_sha=_COMMIT_SHA,
            verifier_id="declaracao-manual",
            command="manual",
            summary="Apenas declarado sem hash SHA-256.",
            declared_only=True,
        )
    )

    report = evaluate_homologation_matrix(
        evidence,
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
    )

    assert report.gates[GateId.G4].state is ChecklistItemState.BLOCKED
    assert (
        "DECLARED_ONLY_EVIDENCE_WITHOUT_ARTIFACT_SHA256" in report.gates[GateId.G4].blocking_reasons
    )
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


@pytest.mark.parametrize(
    "missing_field",
    [
        "evidence_id",
        "artifact_sha256",
        "artifact_path",
        "commit_sha",
        "verifier_id",
        "command",
        "summary",
    ],
)
def test_homologation_matrix_blocks_closing_without_any_required_field(
    missing_field: str,
) -> None:
    """Bloqueio fail-closed de fechamento sem qualquer campo obrigatório de evidência."""
    assert missing_field in REQUIRED_CLOSING_EVIDENCE_FIELDS

    kwargs: dict[str, Any] = {
        "evidence_id": "ev-g6-closing",
        "gate_id": GateId.G6,
        "claimed_state": ChecklistItemState.TESTED_PASS,
        "artifact_sha256": _sha("g6-closing"),
        "artifact_path": "artifacts/g6_closing.json",
        "commit_sha": _COMMIT_SHA,
        "verifier_id": "verificador-g6",
        "command": "pytest -v -k g6",
        "summary": "Fechamento do gate G6.",
    }
    kwargs[missing_field] = "" if missing_field in {"evidence_id", "summary"} else None

    evidence = [rec for rec in _all_prereq_passing_evidence() if rec.gate_id is not GateId.G6]
    evidence.append(EvidenceRecord(**kwargs))

    report = evaluate_homologation_matrix(
        evidence,
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
    )

    assert report.gates[GateId.G6].state is ChecklistItemState.BLOCKED
    assert (
        f"MISSING_REQUIRED_CLOSING_FIELD:{missing_field}"
        in report.gates[GateId.G6].blocking_reasons
    )
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False


@pytest.mark.parametrize("net_fs", ["nfs", "nfs4", "smb", "smb3", "cifs"])
def test_homologation_matrix_blocks_nfs_and_smb_as_not_established(net_fs: str) -> None:
    """Filesystems de rede (NFS/SMB/CIFS) permanecem NOT_ESTABLISHED e bloqueiam promoção."""
    g9_platforms = [
        *_all_four_g9_platforms(),
        PlatformDurabilityEvidence(
            platform_id=net_fs,
            state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=_sha(f"netfs-{net_fs}"),
            commit_sha=_COMMIT_SHA,
            verifier_id="runner-netfs",
        ),
    ]

    report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_platforms,
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
    )

    assert report.network_fs_status["nfs"] == NETWORK_FS_SUPPORT_STATUS
    assert report.network_fs_status["smb"] == NETWORK_FS_SUPPORT_STATUS
    assert report.network_fs_status[net_fs] == NETWORK_FS_SUPPORT_STATUS
    assert report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert f"G9_NETWORK_FS_NOT_ESTABLISHED:{net_fs}" in report.gates[GateId.G9].blocking_reasons
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False


@pytest.mark.parametrize("omitted_platform", REQUIRED_G9_PLATFORMS)
def test_homologation_matrix_g9_requires_all_four_platforms(omitted_platform: str) -> None:
    """Gate G9 exige todas as 4 plataformas (linux_ext4, linux_xfs, macos_apfs, windows_ntfs)."""
    partial_platforms = [
        plat for plat in _all_four_g9_platforms() if plat.platform_id != omitted_platform
    ]

    report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=partial_platforms,
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=_DEFAULT_TRUST_STORE,
    )

    assert report.g9_platform_matrix[omitted_platform] is ChecklistItemState.NOT_STARTED
    assert report.gates[GateId.G9].state is ChecklistItemState.PARTIAL
    assert f"G9_PLATFORM_INCOMPLETE:{omitted_platform}" in report.gates[GateId.G9].blocking_reasons
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False


@pytest.mark.parametrize(
    ("author_id", "executor_id", "approver_id"),
    [
        ("eng-alice", "ci-runner", "eng-alice"),
        ("eng-alice", "ci-runner", "  ENG-ALICE  "),
        ("eng-alice", "ci-runner", "ci-runner"),
        ("eng-alice", "ci-runner", "CI-RUNNER"),
    ],
)
def test_homologation_matrix_rejects_g12_self_approval(
    author_id: str,
    executor_id: str,
    approver_id: str,
) -> None:
    """Gate G12 rejeita auto-aprovação (approver == author ou approver == executor)."""
    self_approval = G12ApprovalRecord(
        author_id=author_id,
        executor_id=executor_id,
        approver_id=approver_id,
        scope_statement="Tentativa de auto-aprovação.",
        artifact_sha256=_sha("self-approval"),
        commit_sha=_COMMIT_SHA,
        approved_for_freeze=True,
    )

    report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=self_approval,
        trust_store=_DEFAULT_TRUST_STORE,
    )

    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_SELF_APPROVAL_FORBIDDEN" in report.gates[GateId.G12].blocking_reasons
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert report.readiness_status is ReleaseReadinessStatus.INTEGRATION_TESTS_PASSED
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_distinguishes_epistemic_states_and_readiness_levels() -> None:
    """Verifica separação estrita dos níveis de prontidão e invariantes de HomologationMatrixReport."""
    # 1. READY_FOR_INTEGRATION_TESTING (G0/G1 implementados/verificados estaticamente, sem falhas)
    ready_report = evaluate_homologation_matrix(
        [
            _valid_evidence(GateId.G0, state=ChecklistItemState.STATIC_VERIFIED),
            _valid_evidence(GateId.G1, state=ChecklistItemState.IMPLEMENTED),
        ]
    )
    assert ready_report.readiness_status is ReleaseReadinessStatus.READY_FOR_INTEGRATION_TESTING
    assert ready_report.g12_homologated is False
    assert ready_report.frozen_allowed is False

    # 2. INTEGRATION_TESTS_PASSED (G0–G11 em TESTED_PASS, sem aprovação G12)
    tested_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=None,
        trust_store=_DEFAULT_TRUST_STORE,
    )
    assert tested_report.readiness_status is ReleaseReadinessStatus.INTEGRATION_TESTS_PASSED
    assert tested_report.g12_homologated is False
    assert tested_report.frozen_allowed is False

    # 3. HOMOLOGATED_WITH_SCOPE (G0–G11 TESTED_PASS + aprovação independente, approved_for_freeze=False)
    homologated_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
        trust_store=_DEFAULT_TRUST_STORE,
    )
    assert homologated_report.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert homologated_report.readiness_status is ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
    assert homologated_report.g12_homologated is True
    assert homologated_report.frozen_allowed is False
    assert homologated_report.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # 4. FROZEN (apenas com G12 homologado e approved_for_freeze=True, ainda AGI=NOT_DEMONSTRATED)
    frozen_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=_DEFAULT_TRUST_STORE,
    )
    assert frozen_report.readiness_status is ReleaseReadinessStatus.FROZEN
    assert frozen_report.g12_homologated is True
    assert frozen_report.frozen_allowed is True
    assert frozen_report.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # 5. Invariante de construção bloqueia violação de fronteira epistêmica AGI
    with pytest.raises(IntegrityError, match="AGI_EPISTEMIC_BOUNDARY_VIOLATION"):
        HomologationMatrixReport(
            gates=frozen_report.gates,
            readiness_status=ReleaseReadinessStatus.FROZEN,
            g12_homologated=True,
            frozen_allowed=True,
            g9_platform_matrix=frozen_report.g9_platform_matrix,
            network_fs_status=frozen_report.network_fs_status,
            agi_status="DEMONSTRATED",
        )


def test_homologation_matrix_consumes_real_nca001_adapter_and_platform_lock_matrix(
    tmp_path: Path,
) -> None:
    """Consome diretamente NCA001LedgerAdapter e evaluate_platform_lock_matrix() reais em disco."""
    signers, ts = _make_real_pki()

    # Caso A: adaptador em LOCAL_DEV_ONLY + lock matrix sem atestação Windows -> G2 FAIL, G3 PARTIAL, G10 BLOCKED
    local_adapter = NCA001LedgerAdapter(
        workspace_dir=str(tmp_path / "local_adapter"),
        signers=signers,
        trust_store=ts,
        deployment_profile=ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    )
    local_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        nca001_adapter=local_adapter,
        platform_lock_work_dir=str(tmp_path / "lock_probe_local"),
    )
    assert local_report.gates[GateId.G2].state is ChecklistItemState.TESTED_FAIL
    assert local_report.gates[GateId.G10].state is ChecklistItemState.BLOCKED
    assert local_report.gates[GateId.G3].state is ChecklistItemState.PARTIAL
    assert local_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert local_report.g12_homologated is False
    assert local_report.frozen_allowed is False
    assert local_report.anti_rollback_verdict is not None
    assert local_report.anti_rollback_verdict["g2_status"] == "TESTED_FAIL"
    assert local_report.anti_rollback_verdict["g10_status"] == "NOT_APPROVED"
    assert local_report.platform_lock_matrix is not None
    assert local_report.platform_lock_matrix["nfs_negative"] == "PASS"

    # Caso B: adaptador controlado com testemunha monotônica real + atestação Windows Ed25519 assinada
    witness = _DiskMonotonicEpochWitness(str(tmp_path / "controlled_witness.json"))
    controlled_adapter = NCA001LedgerAdapter(
        workspace_dir=str(tmp_path / "controlled_adapter"),
        signers=signers,
        trust_store=ts,
        monotonic_witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
    )
    win_att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-NTFS-Runner",
        commit_sha=_COMMIT_SHA,
        executed=True,
        passed=True,
        lock_probe_sha256=_sha("win-lock-probe"),
        signer=signers["m4_gate"],
    )
    lock_status, lock_matrix, lock_detail = evaluate_platform_lock_matrix(
        str(tmp_path / "lock_probe_controlled"),
        windows_attestation=win_att,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert lock_status is NCA001GateStatus.PASS

    controlled_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(signer=signers["m4_gate"]),
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=False, signer=signers["approver"]
        ),
        nca001_adapter=controlled_adapter,
        platform_lock_result=(lock_status, lock_matrix, lock_detail),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert controlled_report.gates[GateId.G2].state is ChecklistItemState.TESTED_PASS
    assert controlled_report.gates[GateId.G3].state is ChecklistItemState.TESTED_PASS
    assert controlled_report.gates[GateId.G10].state is ChecklistItemState.TESTED_PASS
    assert controlled_report.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert controlled_report.readiness_status is ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
    assert controlled_report.g12_homologated is True
    assert controlled_report.frozen_allowed is False
    assert controlled_report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_real_baseline_inspection_keeps_g12_and_frozen_blocked(
    tmp_path: Path,
) -> None:
    """Inspeção real do baseline ledger_v0616 em main mantém G12/FROZEN bloqueados e AGI=NOT_DEMONSTRATED."""
    report = inspect_ledger_v0616_baseline(str(tmp_path / "baseline"), commit_sha=_COMMIT_SHA)

    assert set(report.gates.keys()) == set(ALL_GATE_IDS)
    assert len(report.gates) == 13
    assert set(report.checklist_states.keys()) == set(ALL_CHECKLIST_IDS)
    assert len(CHECKLIST_CATALOG) == 13
    assert set(report.manifest_coverage.keys()) == set(MANIFEST_ITEM_IDS)
    assert len(MANIFEST_CATALOG) == 24

    assert report.gates[GateId.G2].state is ChecklistItemState.TESTED_FAIL
    assert report.gates[GateId.G3].state is ChecklistItemState.PARTIAL
    assert report.gates[GateId.G10].state is ChecklistItemState.BLOCKED
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert report.readiness_status is ReleaseReadinessStatus.BLOCKED_INCOMPLETE_GATES
    assert report.network_fs_status["nfs"] == NETWORK_FS_SUPPORT_STATUS
    assert report.network_fs_status["smb"] == NETWORK_FS_SUPPORT_STATUS
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    serialized = report.to_dict()
    assert serialized["agi_status"] == AGI_STATUS_NOT_DEMONSTRATED
    assert serialized["g12_homologated"] is False
    assert serialized["frozen_allowed"] is False


def test_homologation_module_has_zero_assert_statements_and_linear_aggregation() -> None:
    """Guardrail #2: zero `assert` em produção (compatível com `python -O`) e agregação O(G + E)."""
    source = inspect.getsource(hom_mod)
    tree = ast.parse(source)
    assert_nodes = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], f"Encontrado assert proibido em homologation.py: {assert_nodes}"

    # Agregação determinística O(G + E) sobre grande volume de evidências
    bulk_evidence: list[EvidenceRecord] = []
    for idx in range(2_000):
        gid = PREREQUISITE_GATE_IDS[idx % len(PREREQUISITE_GATE_IDS)]
        bulk_evidence.append(_valid_evidence(gid, suffix=f"bulk-{idx}"))

    report = evaluate_homologation_matrix(
        bulk_evidence,
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
        trust_store=_DEFAULT_TRUST_STORE,
    )
    assert report.g12_homologated is True
    assert report.readiness_status is ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
    assert sum(len(report.gates[gid].evidence_ids) for gid in PREREQUISITE_GATE_IDS) == 2_000
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_blocks_g11_and_g12_with_partial_20_of_115_adversarial_coverage() -> (
    None
):
    """Guardrail #1: G11 bloqueia/rebaixa com cobertura adversarial parcial 20/115 e bloqueia G12."""
    partial_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"adv-{tid}"),
            detail=f"Execução real do cenário {tid}.",
        )
        for tid in SUITE_I_IMPLEMENTED_IDS[:20]
    ]
    partial_report = evaluate_adversarial_coverage(partial_results)
    assert partial_report.tested_pass_count == 20
    assert partial_report.not_started_count == 95

    report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        adversarial_report=partial_report,
    )

    assert report.gates[GateId.G11].state is ChecklistItemState.PARTIAL
    assert "G11_ADVERSARIAL_COVERAGE_INCOMPLETE:20/115" in report.gates[GateId.G11].blocking_reasons
    assert partial_report.report_sha256 in report.gates[GateId.G11].artifact_sha256s
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert report.readiness_status not in {
        ReleaseReadinessStatus.INTEGRATION_TESTS_PASSED,
        ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE,
        ReleaseReadinessStatus.FROZEN,
    }
    assert report.adversarial_coverage is not None
    assert report.adversarial_coverage["tested_pass_count"] == 20
    assert report.to_dict()["adversarial_coverage"]["not_started_count"] == 95
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_g11_fails_on_failures_blocks_on_zero_and_passes_on_115_of_115() -> (
    None
):
    """G11 falha com failed_ids não vazio, bloqueia com 0/115 e só passa com 115/115 sem falhas."""
    # 1. Falha explícita em 1 de 115 -> G11 = TESTED_FAIL e G12 bloqueado
    failing_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=(
                AdversarialTestState.TESTED_FAIL
                if tid == "T-115"
                else AdversarialTestState.TESTED_PASS
            ),
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"adv-fail-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    fail_adv_report = evaluate_adversarial_coverage(failing_results)
    fail_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        adversarial_report=fail_adv_report,
    )
    assert fail_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert "G11_ADVERSARIAL_TESTED_FAIL:1/115" in fail_matrix.gates[GateId.G11].blocking_reasons
    assert fail_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert fail_matrix.g12_homologated is False
    assert fail_matrix.frozen_allowed is False

    # 2. Caso 0/115 com evidência tentando fechar G11 -> G11 = BLOCKED
    empty_adv_report = evaluate_adversarial_coverage([])
    empty_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        adversarial_report=empty_adv_report,
    )
    assert empty_matrix.gates[GateId.G11].state is ChecklistItemState.BLOCKED
    assert (
        "G11_ADVERSARIAL_COVERAGE_INCOMPLETE:0/115"
        in empty_matrix.gates[GateId.G11].blocking_reasons
    )
    assert empty_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert empty_matrix.g12_homologated is False

    # 3. Caso bloqueado em 1 de 115 -> G11 = BLOCKED
    blocked_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=(
                AdversarialTestState.BLOCKED if tid == "T-114" else AdversarialTestState.TESTED_PASS
            ),
            executed_real=(tid != "T-114"),
            used_mocks=False,
            evidence_sha256=_sha(f"adv-blk-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    blocked_adv_report = evaluate_adversarial_coverage(blocked_results)
    blocked_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        adversarial_report=blocked_adv_report,
    )
    assert blocked_matrix.gates[GateId.G11].state is ChecklistItemState.BLOCKED
    assert "G11_ADVERSARIAL_BLOCKED:1/115" in blocked_matrix.gates[GateId.G11].blocking_reasons
    assert blocked_matrix.g12_homologated is False

    # 4. Cobertura integral 115/115 sem falhas -> G11 = TESTED_PASS e G12 = HOMOLOGATED
    full_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"adv-full-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    full_adv_report = evaluate_adversarial_coverage(full_results)
    assert full_adv_report.tested_pass_count == 115
    assert full_adv_report.failed_ids == ()

    full_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
        adversarial_report=full_adv_report,
        trust_store=_DEFAULT_TRUST_STORE,
    )
    assert full_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_PASS
    assert full_matrix.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert full_matrix.readiness_status is ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
    assert full_matrix.g12_homologated is True
    assert full_matrix.frozen_allowed is False
    assert full_matrix.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_blocks_g8_with_unmanifested_file_and_passes_clean_manifest(
    tmp_path: Path,
) -> None:
    """Guardrail #1: G8 bloqueia com arquivo não manifestado ou verificação falha e passa com manifesto íntegro."""
    evidence_dir = tmp_path / "evidence_bundle"
    evidence_dir.mkdir(parents=True, exist_ok=True)
    report_file = evidence_dir / "nca001-gate-report-v0.6.17.json"
    report_file.write_text('{"schema": "v0.6.17", "ok": true}\n', encoding="utf-8")

    write_v0617_sha256_manifest(str(evidence_dir))
    baseline_mf = verify_v0617_sha256_manifest(str(evidence_dir))

    # 1. Arquivo extra não manifestado em disco -> verify_v0617_sha256_manifest falha fechado
    # e a matriz G8 também bloqueia defensivamente qualquer resultado com unmanifested_files.
    extra_file = evidence_dir / "rogue_unmanifested.txt"
    extra_file.write_text("fora do manifesto", encoding="utf-8")
    with pytest.raises(IntegrityError, match="V0617_MANIFEST_UNMANIFESTED_EXTRA_FILE"):
        verify_v0617_sha256_manifest(str(evidence_dir))

    dirty_mf = V0617ManifestVerificationResult(
        verified_files=dict(baseline_mf.verified_files),
        unmanifested_files=("rogue_unmanifested.txt",),
        warnings=("V0617_MANIFEST_UNMANIFESTED_FILE (rogue_unmanifested.txt)",),
    )
    assert dirty_mf.unmanifested_files == ("rogue_unmanifested.txt",)

    dirty_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        manifest_verification=dirty_mf,
    )
    assert dirty_matrix.gates[GateId.G8].state is ChecklistItemState.BLOCKED
    assert (
        "G8_MANIFEST_UNMANIFESTED_FILES:rogue_unmanifested.txt"
        in dirty_matrix.gates[GateId.G8].blocking_reasons
    )
    assert dirty_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert dirty_matrix.g12_homologated is False
    assert dirty_matrix.frozen_allowed is False
    assert dirty_matrix.manifest_verification is not None
    assert dirty_matrix.manifest_verification["unmanifested_files"] == ["rogue_unmanifested.txt"]

    # 2. Verificação vazia/falha (0 arquivos verificados) -> G8 = TESTED_FAIL e G12 bloqueado
    empty_mf = V0617ManifestVerificationResult(verified_files={})
    empty_mf_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        manifest_verification=empty_mf,
    )
    assert empty_mf_matrix.gates[GateId.G8].state is ChecklistItemState.TESTED_FAIL
    assert (
        "G8_MANIFEST_VERIFICATION_FAILED:NO_VERIFIED_FILES"
        in empty_mf_matrix.gates[GateId.G8].blocking_reasons
    )
    assert empty_mf_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert empty_mf_matrix.g12_homologated is False

    # 3. Manifesto íntegro sem arquivos extras -> G8 = TESTED_PASS e G12 = HOMOLOGATED
    extra_file.unlink()
    clean_mf = verify_v0617_sha256_manifest(str(evidence_dir))
    assert clean_mf.unmanifested_files == ()
    assert clean_mf.warnings == ()

    clean_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
        manifest_verification=clean_mf,
        trust_store=_DEFAULT_TRUST_STORE,
    )
    assert clean_matrix.gates[GateId.G8].state is ChecklistItemState.TESTED_PASS
    assert clean_matrix.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert clean_matrix.readiness_status is ReleaseReadinessStatus.HOMOLOGATED_WITH_SCOPE
    assert clean_matrix.g12_homologated is True
    assert clean_matrix.agi_status == AGI_STATUS_NOT_DEMONSTRATED


def test_homologation_matrix_rejects_invalid_adversarial_or_manifest_types() -> None:
    """Tipos inválidos para adversarial_report ou manifest_verification falham fechado com IntegrityError."""
    with pytest.raises(IntegrityError, match="INVALID_ADVERSARIAL_REPORT_TYPE"):
        evaluate_homologation_matrix(
            _all_prereq_passing_evidence(),
            adversarial_report={"tested_pass_count": 115},  # type: ignore[arg-type]
        )

    with pytest.raises(IntegrityError, match="INVALID_MANIFEST_VERIFICATION_TYPE"):
        evaluate_homologation_matrix(
            _all_prereq_passing_evidence(),
            manifest_verification={"verified_files": {}},  # type: ignore[arg-type]
        )


def test_ledger_v0616_public_package_exports_homologation_and_adversarial_catalog() -> None:
    """Valida reexportação completa da API pública de homologation e adversarial_catalog em ledger_v0616."""
    pkg_all = set(ledger_pkg.__all__)

    for symbol in hom_mod.__all__:
        assert symbol in pkg_all, f"Símbolo ausente em ledger_v0616.__all__: {symbol}"
        assert getattr(ledger_pkg, symbol) is getattr(hom_mod, symbol)

    for symbol in adv_mod.__all__:
        assert symbol in pkg_all, f"Símbolo ausente em ledger_v0616.__all__: {symbol}"
        assert getattr(ledger_pkg, symbol) is getattr(adv_mod, symbol)


def test_g12_rejects_unsigned_or_forged_approval_for_frozen() -> None:
    """Guardrail #1: G12 exige assinatura Ed25519 válida contra AuthorityTrustStore para HOMOLOGATED/FROZEN."""
    signers, ts = _make_real_pki()
    g9_signed = _all_four_g9_platforms(signer=signers["m4_gate"])

    # 1. Aprovação sem assinatura -> bloqueada com G12_APPROVAL_SIGNATURE_REQUIRED
    unsigned_approval = G12ApprovalRecord(
        author_id="autora-engenharia",
        executor_id="executor-ci-dedicado",
        approver_id=signers["approver"].principal_id,
        scope_statement="Tentativa sem assinatura Ed25519.",
        artifact_sha256=_sha("g12-unsigned"),
        commit_sha=_COMMIT_SHA,
        approved_for_freeze=True,
    )
    unsigned_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=unsigned_approval,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert unsigned_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_APPROVAL_SIGNATURE_REQUIRED" in unsigned_report.gates[GateId.G12].blocking_reasons
    assert unsigned_report.g12_homologated is False
    assert unsigned_report.frozen_allowed is False
    assert unsigned_report.readiness_status is ReleaseReadinessStatus.INTEGRATION_TESTS_PASSED

    # 2. Aprovação assinada sem trust_store -> bloqueada com G12_APPROVAL_TRUST_STORE_REQUIRED
    valid_signed = _valid_independent_g12_approval(
        approved_for_freeze=True, signer=signers["approver"]
    )
    assert valid_signed.signature_domain == G12_APPROVAL_SIGN_DOMAIN
    no_ts_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=valid_signed,
        trust_store=None,
    )
    assert no_ts_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_APPROVAL_TRUST_STORE_REQUIRED" in no_ts_report.gates[GateId.G12].blocking_reasons
    assert no_ts_report.g12_homologated is False
    assert no_ts_report.frozen_allowed is False

    # 3. Payload adulterado pós-assinatura (approved_for_freeze alterado de False para True)
    signed_non_freeze = _valid_independent_g12_approval(
        approved_for_freeze=False, signer=signers["approver"]
    )
    tampered_freeze = G12ApprovalRecord(
        author_id=signed_non_freeze.author_id,
        executor_id=signed_non_freeze.executor_id,
        approver_id=signed_non_freeze.approver_id,
        scope_statement=signed_non_freeze.scope_statement,
        artifact_sha256=signed_non_freeze.artifact_sha256,
        commit_sha=signed_non_freeze.commit_sha,
        approved_for_freeze=True,
        approver_role=signed_non_freeze.approver_role,
        approver_public_key_hex=signed_non_freeze.approver_public_key_hex,
        signature_hex=signed_non_freeze.signature_hex,
        signature_domain=signed_non_freeze.signature_domain,
    )
    tampered_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=tampered_freeze,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert tampered_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_APPROVAL_SIGNATURE_INVALID" in tampered_report.gates[GateId.G12].blocking_reasons
    assert tampered_report.g12_homologated is False
    assert tampered_report.frozen_allowed is False

    # 4. Assinatura forjada por chave não registrada no trust_store
    rogue_signer = PrincipalSigner.generate(signers["approver"].principal_id, "recovery_approver")
    forged_approval = _valid_independent_g12_approval(approved_for_freeze=True, signer=rogue_signer)
    forged_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=forged_approval,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert forged_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_APPROVAL_SIGNATURE_INVALID" in forged_report.gates[GateId.G12].blocking_reasons
    assert forged_report.frozen_allowed is False

    # 5. Papel não autorizado (observer) tentando assinar aprovação G12
    unauthorized_approval = _valid_independent_g12_approval(
        approved_for_freeze=True, signer=signers["observer"]
    )
    unauth_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=unauthorized_approval,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert unauth_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_APPROVAL_SIGNATURE_INVALID" in unauth_report.gates[GateId.G12].blocking_reasons
    assert unauth_report.frozen_allowed is False

    # 6. Divergência de expected_commit_sha
    commit_mismatch_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=valid_signed,
        trust_store=ts,
        expected_commit_sha="deadbeef1234567890abcdef1234567890abcdef",
    )
    assert commit_mismatch_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert (
        "G12_APPROVAL_SIGNATURE_INVALID"
        in commit_mismatch_report.gates[GateId.G12].blocking_reasons
    )
    assert commit_mismatch_report.frozen_allowed is False

    # 7. Verificação positiva com assinatura Ed25519 válida e principal ativo -> FROZEN permitido
    verified = verify_g12_approval(valid_signed, ts, expected_commit_sha=_COMMIT_SHA)
    assert verified == valid_signed
    ok_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=valid_signed,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert ok_report.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert ok_report.g12_homologated is True
    assert ok_report.frozen_allowed is True
    assert ok_report.readiness_status is ReleaseReadinessStatus.FROZEN
    assert ok_report.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # 8. Principal revogado no trust_store -> rejeitado fail-closed
    ts.revoke_principal(signers["approver"].principal_id)
    revoked_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=valid_signed,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert revoked_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert "G12_APPROVAL_SIGNATURE_INVALID" in revoked_report.gates[GateId.G12].blocking_reasons
    assert revoked_report.g12_homologated is False
    assert revoked_report.frozen_allowed is False


def test_g9_rejects_unsigned_platform_durability_evidence() -> None:
    """Guardrail #1: G9 bloqueia plataforma obrigatória em TESTED_PASS sem atestação Ed25519 válida."""
    signers, ts = _make_real_pki()
    valid_g12 = _valid_independent_g12_approval(
        approved_for_freeze=True, signer=signers["approver"]
    )

    # 1. Plataforma sem signed_attestation -> G9_PLATFORM_ATTESTATION_REQUIRED
    missing_att_platforms = [
        PlatformDurabilityEvidence(
            platform_id="windows_ntfs",
            state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=_sha("g9-windows_ntfs"),
            commit_sha=_COMMIT_SHA,
            verifier_id="runner-windows_ntfs",
            signed_attestation=None,
        ),
        *(
            _signed_g9_platform(plat, signer=signers["m4_gate"])
            for plat in REQUIRED_G9_PLATFORMS
            if plat != "windows_ntfs"
        ),
    ]
    missing_att_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=missing_att_platforms,
        g12_approval=valid_g12,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert missing_att_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert missing_att_report.g9_platform_matrix["windows_ntfs"] is ChecklistItemState.BLOCKED
    assert (
        "G9_PLATFORM_ATTESTATION_REQUIRED:windows_ntfs"
        in missing_att_report.gates[GateId.G9].blocking_reasons
    )
    assert missing_att_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert missing_att_report.g12_homologated is False
    assert missing_att_report.frozen_allowed is False

    # 2. Atestação com lock_probe_sha256 divergente de entry.artifact_sha256 -> G9_PLATFORM_ATTESTATION_INVALID
    mismatched_att = sign_platform_attestation(
        os_name="posix",
        platform_info="Runner-linux_ext4",
        commit_sha=_COMMIT_SHA,
        executed=True,
        passed=True,
        lock_probe_sha256=_sha("outro-artefato"),
        signer=signers["m4_gate"],
    )
    sha_mismatch_platforms = [
        PlatformDurabilityEvidence(
            platform_id="linux_ext4",
            state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=_sha("g9-linux_ext4"),
            commit_sha=_COMMIT_SHA,
            verifier_id="runner-linux_ext4",
            signed_attestation=mismatched_att,
        ),
        *(
            _signed_g9_platform(plat, signer=signers["m4_gate"])
            for plat in REQUIRED_G9_PLATFORMS
            if plat != "linux_ext4"
        ),
    ]
    sha_mismatch_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=sha_mismatch_platforms,
        g12_approval=valid_g12,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert sha_mismatch_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert (
        "G9_PLATFORM_ATTESTATION_INVALID:linux_ext4"
        in sha_mismatch_report.gates[GateId.G9].blocking_reasons
    )
    assert sha_mismatch_report.g12_homologated is False

    # 3. Atestação assinada com passed=False -> bloqueada mesmo se entry.state=TESTED_PASS
    failed_att_platforms = [
        _signed_g9_platform(
            "macos_apfs",
            state=ChecklistItemState.TESTED_PASS,
            signer=signers["m4_gate"],
            passed=False,
        ),
        *(
            _signed_g9_platform(plat, signer=signers["m4_gate"])
            for plat in REQUIRED_G9_PLATFORMS
            if plat != "macos_apfs"
        ),
    ]
    failed_att_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=failed_att_platforms,
        g12_approval=valid_g12,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert failed_att_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert (
        "G9_PLATFORM_ATTESTATION_INVALID:macos_apfs"
        in failed_att_report.gates[GateId.G9].blocking_reasons
    )
    assert failed_att_report.g12_homologated is False

    # 4. Atestação assinada com chave não confiável (forjada) -> bloqueada
    rogue_m4 = PrincipalSigner.generate(signers["m4_gate"].principal_id, "m4_gate")
    forged_g9_platforms = [
        _signed_g9_platform("linux_xfs", signer=rogue_m4),
        *(
            _signed_g9_platform(plat, signer=signers["m4_gate"])
            for plat in REQUIRED_G9_PLATFORMS
            if plat != "linux_xfs"
        ),
    ]
    forged_g9_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=forged_g9_platforms,
        g12_approval=valid_g12,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert forged_g9_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert (
        "G9_PLATFORM_ATTESTATION_INVALID:linux_xfs"
        in forged_g9_report.gates[GateId.G9].blocking_reasons
    )
    assert forged_g9_report.g12_homologated is False

    # 5. Atestação POSIX aplicada indevidamente a windows_ntfs -> bloqueada por OS mismatch
    wrong_os_att = sign_platform_attestation(
        os_name="posix",
        platform_info="Linux-forging-Windows",
        commit_sha=_COMMIT_SHA,
        executed=True,
        passed=True,
        lock_probe_sha256=_sha("g9-windows_ntfs"),
        signer=signers["m4_gate"],
    )
    wrong_os_platforms = [
        PlatformDurabilityEvidence(
            platform_id="windows_ntfs",
            state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=_sha("g9-windows_ntfs"),
            commit_sha=_COMMIT_SHA,
            verifier_id="runner-windows_ntfs",
            signed_attestation=wrong_os_att,
        ),
        *(
            _signed_g9_platform(plat, signer=signers["m4_gate"])
            for plat in REQUIRED_G9_PLATFORMS
            if plat != "windows_ntfs"
        ),
    ]
    wrong_os_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=wrong_os_platforms,
        g12_approval=valid_g12,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert wrong_os_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert (
        "G9_PLATFORM_ATTESTATION_INVALID:windows_ntfs"
        in wrong_os_report.gates[GateId.G9].blocking_reasons
    )
    assert wrong_os_report.g12_homologated is False


def _make_benchmark_report(
    *,
    quadratic_regression_detected: bool = False,
    failing_case_id: str | None = None,
    commit_sha: str = _COMMIT_SHA,
) -> BenchmarkK1K24Report:
    cases = tuple(
        BenchmarkCaseMetric(
            case_id=cid,
            category=(
                "SEGMENT_ROTATION"
                if idx < 8
                else ("JSON_DOS_LIMITS" if idx < 16 else "HOMOLOGATION_SCALABILITY")
            ),
            passed=(cid != failing_case_id),
            measured_value=1.0,
            threshold_value=2.0,
            unit="ratio",
            detail=f"Caso {cid} para teste consumidor de homologação.",
        )
        for idx, cid in enumerate(BENCHMARK_K1_K24_IDS)
    )
    return BenchmarkK1K24Report.build(
        cases=cases,
        quadratic_regression_detected=quadratic_regression_detected,
        commit_sha=commit_sha,
        verifier_id="verificador-bench-k1-k24",
    )


def _make_platform_probe(
    fs_type: str,
    *,
    signer: PrincipalSigner | None = None,
) -> PlatformNativeProbeResult:
    all_j_pass = tuple(
        PlatformCheckJResult(
            check_id=cid,
            title=f"Verificação {cid}",
            state=ChecklistItemState.TESTED_PASS,
            detail=f"Sonda {cid} executada em {fs_type}.",
        )
        for cid in PLATFORM_J1_J12_IDS
    )
    return PlatformNativeProbeResult.build(
        os_name="nt" if fs_type == "ntfs" else "posix",
        platform_info=f"Runner-{fs_type}",
        detected_filesystem=fs_type,
        j1_j12_results=all_j_pass,
        commit_sha=_COMMIT_SHA,
        verifier_id=f"runner-{fs_type}",
        signer=signer,
    )


def test_homologation_matrix_g11_fails_on_quadratic_regression_and_benchmark_failure() -> None:
    """Guardrail #1: quadratic_regression_detected=True reprova G11, anexa SHA-256 e bloqueia G12."""
    signers, ts = _make_real_pki()
    g9_signed = _all_four_g9_platforms(signer=signers["m4_gate"])
    quad_bench = _make_benchmark_report(quadratic_regression_detected=True)
    assert quad_bench.quadratic_regression_detected is True
    assert quad_bench.all_passed is False

    quad_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=True, signer=signers["approver"]
        ),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
        benchmark_report=quad_bench,
    )

    assert quad_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert "G11_QUADRATIC_REGRESSION_DETECTED" in quad_matrix.gates[GateId.G11].blocking_reasons
    assert "G11_BENCHMARK_K1_K24_FAILED" in quad_matrix.gates[GateId.G11].blocking_reasons
    assert quad_bench.report_sha256 in quad_matrix.gates[GateId.G11].artifact_sha256s
    assert quad_matrix.benchmark_k1_k24 is not None
    assert quad_matrix.benchmark_k1_k24["quadratic_regression_detected"] is True
    assert quad_matrix.to_dict()["benchmark_k1_k24"]["report_sha256"] == quad_bench.report_sha256
    assert quad_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert quad_matrix.g12_homologated is False
    assert quad_matrix.frozen_allowed is False
    assert quad_matrix.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # Falha em caso individual sem regressão quadrática também reprova G11
    case_fail_bench = _make_benchmark_report(
        quadratic_regression_detected=False, failing_case_id="K10"
    )
    case_fail_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=True, signer=signers["approver"]
        ),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
        benchmark_report=case_fail_bench,
    )
    assert case_fail_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert "G11_BENCHMARK_K1_K24_FAILED" in case_fail_matrix.gates[GateId.G11].blocking_reasons
    assert (
        "G11_QUADRATIC_REGRESSION_DETECTED"
        not in case_fail_matrix.gates[GateId.G11].blocking_reasons
    )
    assert case_fail_bench.report_sha256 in case_fail_matrix.gates[GateId.G11].artifact_sha256s
    assert case_fail_matrix.g12_homologated is False

    # Bateria K1–K24 integralmente aprovada preserva G11=TESTED_PASS e permite G12=HOMOLOGATED
    ok_bench = _make_benchmark_report(quadratic_regression_detected=False)
    ok_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=False, signer=signers["approver"]
        ),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
        benchmark_report=ok_bench,
    )
    assert ok_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_PASS
    assert ok_bench.report_sha256 in ok_matrix.gates[GateId.G11].artifact_sha256s
    assert ok_matrix.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert ok_matrix.g12_homologated is True
    assert ok_matrix.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # Bateria K1–K24 aprovada não infla G11 quando adversarial_report está parcial
    partial_adv = evaluate_adversarial_coverage(
        [
            AdversarialExecutionResult(
                test_id=tid,
                state=AdversarialTestState.TESTED_PASS,
                executed_real=True,
                used_mocks=False,
                evidence_sha256=_sha(f"adv-mix-{tid}"),
            )
            for tid in SUITE_I_IMPLEMENTED_IDS[:10]
        ]
    )
    mixed_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        adversarial_report=partial_adv,
        benchmark_report=ok_bench,
    )
    assert mixed_matrix.gates[GateId.G11].state is ChecklistItemState.PARTIAL
    assert mixed_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert mixed_matrix.g12_homologated is False


def test_homologation_matrix_g9_blocks_overlay_probe_and_accepts_four_supported_probes() -> None:
    """Guardrail #1: PlatformNativeProbeResult em overlay bloqueia G9 e 4 sondas válidas promovem G9."""
    signers, ts = _make_real_pki()
    g9_signed = _all_four_g9_platforms(signer=signers["m4_gate"])
    overlay_probe = _make_platform_probe("overlay", signer=signers["m4_gate"])
    assert overlay_probe.g9_promotable is False
    assert overlay_probe.detected_filesystem == "overlay"

    overlay_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=g9_signed,
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=True, signer=signers["approver"]
        ),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
        platform_probes=(overlay_probe,),
    )

    assert overlay_matrix.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert (
        "G9_EPHEMERAL_OR_UNION_FS_BLOCKED_FAIL_CLOSED:overlay"
        in overlay_matrix.gates[GateId.G9].blocking_reasons
    )
    assert overlay_probe.probe_sha256 in overlay_matrix.gates[GateId.G9].artifact_sha256s
    assert overlay_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert overlay_matrix.g12_homologated is False
    assert overlay_matrix.frozen_allowed is False
    assert overlay_matrix.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # 4 sondas nativas válidas (ext4, xfs, apfs, ntfs) assinadas promovem G9 sem precisar de g9_platforms manual
    four_probes = tuple(
        _make_platform_probe(fs, signer=signers["m4_gate"])
        for fs in sorted(SUPPORTED_G9_REAL_FILESYSTEMS)
    )
    promoted_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=(),
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=False, signer=signers["approver"]
        ),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
        platform_probes=four_probes,
    )
    assert promoted_matrix.gates[GateId.G9].state is ChecklistItemState.TESTED_PASS
    for plat in REQUIRED_G9_PLATFORMS:
        assert promoted_matrix.g9_platform_matrix[plat] is ChecklistItemState.TESTED_PASS
    for probe in four_probes:
        assert probe.probe_sha256 in promoted_matrix.gates[GateId.G9].artifact_sha256s
    assert promoted_matrix.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert promoted_matrix.g12_homologated is True

    # Apenas 3 de 4 sondas -> G9 PARTIAL e G12 bloqueado
    partial_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=(),
        platform_probes=four_probes[:3],
        g12_approval=_valid_independent_g12_approval(
            approved_for_freeze=True, signer=signers["approver"]
        ),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert partial_matrix.gates[GateId.G9].state is ChecklistItemState.PARTIAL
    assert partial_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert partial_matrix.g12_homologated is False

    # Sonda em filesystem suportado (ext4) com falha em item J -> G9 TESTED_FAIL e matriz reflete falha
    failed_j_checks = tuple(
        PlatformCheckJResult(
            check_id=cid,
            title=f"Item {cid}",
            state=(
                ChecklistItemState.TESTED_FAIL if cid == "J4" else ChecklistItemState.TESTED_PASS
            ),
            detail="Falha simulada de contenção LOCK_BUSY." if cid == "J4" else "ok",
        )
        for cid in PLATFORM_J1_J12_IDS
    )
    ext4_fail_probe = PlatformNativeProbeResult.build(
        os_name="posix",
        platform_info="Linux-ext4-fail",
        detected_filesystem="ext4",
        j1_j12_results=failed_j_checks,
        commit_sha=_COMMIT_SHA,
        verifier_id="runner-ext4-fail",
        blocking_reasons=("J4_LOCK_CONTENTION_NOT_ENFORCED",),
    )
    j_fail_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        platform_probes=(ext4_fail_probe,),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
    )
    assert j_fail_matrix.g9_platform_matrix["linux_ext4"] is ChecklistItemState.TESTED_FAIL
    assert j_fail_matrix.gates[GateId.G9].state is ChecklistItemState.TESTED_FAIL
    assert "J4_LOCK_CONTENTION_NOT_ENFORCED" in j_fail_matrix.gates[GateId.G9].blocking_reasons
    assert j_fail_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert j_fail_matrix.g12_homologated is False


@pytest.mark.parametrize("blocked_fs", ["overlay", "tmpfs", "nfs", "smb", "btrfs"])
def test_homologation_matrix_blocks_g9_on_non_promotable_platform_probe(
    tmp_path: Path,
    blocked_fs: str,
) -> None:
    """Sonda nativa não promovível (overlay/tmpfs/nfs/smb/btrfs) bloqueia G9 e G12 fail-closed."""

    def _blocked_fs_detector(_p: str) -> str:
        return blocked_fs

    probe = collect_native_platform_j_evidence(
        str(tmp_path / f"probe_{blocked_fs}"),
        commit_sha=_COMMIT_SHA,
        verifier_id=f"runner-{blocked_fs}",
        fs_type_detector=_blocked_fs_detector,
    )
    assert probe.g9_promotable is False

    report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        platform_probes=(probe,),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
    )
    assert report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert probe.probe_sha256 in report.gates[GateId.G9].artifact_sha256s
    assert any(
        reason in report.gates[GateId.G9].blocking_reasons for reason in probe.blocking_reasons
    )
    assert report.network_fs_status["nfs"] == NETWORK_FS_SUPPORT_STATUS
    assert report.network_fs_status["smb"] == NETWORK_FS_SUPPORT_STATUS
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False


def test_homologation_matrix_rejects_invalid_benchmark_or_platform_probe_types() -> None:
    """Tipos inválidos para benchmark_report ou platform_probes falham fechado com IntegrityError."""
    with pytest.raises(IntegrityError, match="INVALID_BENCHMARK_REPORT_TYPE"):
        evaluate_homologation_matrix(
            _all_prereq_passing_evidence(),
            benchmark_report={"all_passed": True},  # type: ignore[arg-type]
        )

    with pytest.raises(IntegrityError, match="INVALID_PLATFORM_PROBES_TYPE"):
        evaluate_homologation_matrix(
            _all_prereq_passing_evidence(),
            platform_probes="overlay",  # type: ignore[arg-type]
        )

    with pytest.raises(IntegrityError, match="INVALID_PLATFORM_PROBE_TYPE"):
        evaluate_homologation_matrix(
            _all_prereq_passing_evidence(),
            platform_probes=({"detected_filesystem": "ext4"},),  # type: ignore[arg-type]
        )


def test_homologation_cli_main_consolidates_real_artifacts_and_writes_valid_manifest(
    tmp_path: Path,
) -> None:
    """Guardrail #1: homologation.main() consolida artefatos reais em disco com MANIFEST.sha256 válido."""
    art_dir = tmp_path / "artifacts_in"
    art_dir.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "homologation_out"

    # 1. Gera artefatos reais em disco (benchmarks K1–K24, sonda nativa J1–J12 e cobertura adversarial)
    bench_report = run_benchmarks_k1_k24(
        str(tmp_path / "work_bench"),
        commit_sha=_COMMIT_SHA,
        verifier_id="cli-e2e-bench",
    )
    write_atomic_replace(
        str(art_dir / "benchmarks_k1_k24_report.json"),
        canonical_bytes(bench_report.to_dict()),
    )

    probe_overlay = collect_native_platform_j_evidence(
        str(tmp_path / "work_probe_overlay"),
        commit_sha=_COMMIT_SHA,
        verifier_id="cli-e2e-probe",
        fs_type_detector=lambda _p: "overlay",
    )
    write_atomic_replace(
        str(art_dir / "platform_j1_j12_probe.json"),
        canonical_bytes(probe_overlay.to_dict()),
    )

    adv_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"cli-adv-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    adv_report = evaluate_adversarial_coverage(adv_results, commit_sha=_COMMIT_SHA)
    write_atomic_replace(
        str(art_dir / "adversarial_coverage_report.json"),
        canonical_bytes(adv_report.to_dict()),
    )

    write_v0617_sha256_manifest(str(art_dir))

    # 2. Executa homologation.main() sobre o diretório selado de artefatos
    exit_code = hom_mod.main(
        [
            "--artifacts-dir",
            str(art_dir),
            "--commit-sha",
            _COMMIT_SHA,
            "--output-dir",
            str(out_dir),
        ]
    )
    assert exit_code == 0

    report_file = out_dir / "homologation_matrix_report.json"
    assert report_file.is_file()
    mf_verify = verify_v0617_sha256_manifest(str(out_dir))
    assert mf_verify.unmanifested_files == ()
    assert "homologation_matrix_report.json" in mf_verify.verified_files

    consolidated = strict_json_loads(report_file.read_text(encoding="utf-8"))
    assert isinstance(consolidated, dict)
    assert consolidated["agi_status"] == AGI_STATUS_NOT_DEMONSTRATED
    assert consolidated["g12_homologated"] is False
    assert consolidated["frozen_allowed"] is False
    assert consolidated["gates"]["G12"]["state"] == ChecklistItemState.BLOCKED.value
    assert consolidated["gates"]["G8"]["state"] == ChecklistItemState.TESTED_PASS.value
    assert consolidated["gates"]["G9"]["state"] == ChecklistItemState.BLOCKED.value
    assert (
        "G9_EPHEMERAL_OR_UNION_FS_BLOCKED_FAIL_CLOSED:overlay"
        in consolidated["gates"]["G9"]["blocking_reasons"]
    )
    assert consolidated["gates"]["G11"]["state"] == ChecklistItemState.TESTED_PASS.value
    assert consolidated["benchmark_k1_k24"]["report_sha256"] == bench_report.report_sha256
    assert consolidated["adversarial_coverage"]["tested_pass_count"] == 115
    assert consolidated["manifest_verification"]["unmanifested_files"] == []

    # 3. Arquivo extra não manifestado no diretório de entrada falha fechado
    (art_dir / "rogue.txt").write_text("nao manifestado", encoding="utf-8")
    with pytest.raises(IntegrityError, match="V0617_MANIFEST_UNMANIFESTED_EXTRA_FILE"):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(art_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "homologation_out_fail"),
            ]
        )


def test_homologation_cli_main_rejects_cross_commit_benchmark_and_probe_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: homologation.main() rejeita artefatos cross-commit antes de evaluate_homologation_matrix()."""
    other_commit_sha = "1" * 40

    bench_report = run_benchmarks_k1_k24(
        str(tmp_path / "work_bench_other"),
        commit_sha=other_commit_sha,
        verifier_id="cli-cross-commit-bench",
    )
    bench_dir = tmp_path / "bench_artifacts"
    bench_dir.mkdir(parents=True, exist_ok=True)
    bench_file = bench_dir / "benchmarks_k1_k24_report.json"
    write_atomic_replace(str(bench_file), canonical_bytes(bench_report.to_dict()))
    write_v0617_sha256_manifest(str(bench_dir))

    probe_overlay = collect_native_platform_j_evidence(
        str(tmp_path / "work_probe_other"),
        commit_sha=other_commit_sha,
        verifier_id="cli-cross-commit-probe",
        fs_type_detector=lambda _p: "overlay",
    )
    probe_dir = tmp_path / "probe_artifacts"
    probe_dir.mkdir(parents=True, exist_ok=True)
    probe_file = probe_dir / "platform_j1_j12_probe.json"
    write_atomic_replace(str(probe_file), canonical_bytes(probe_overlay.to_dict()))
    write_v0617_sha256_manifest(str(probe_dir))

    def _forbid_matrix_eval(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(
            "evaluate_homologation_matrix não deve ser chamado quando há mismatch de commit_sha na CLI"
        )

    monkeypatch.setattr(hom_mod, "evaluate_homologation_matrix", _forbid_matrix_eval)

    # 1. BenchmarkK1K24Report cross-commit via --artifacts-dir falha fechado
    out_bench_dir = tmp_path / "out_bench_dir"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(bench_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_bench_dir),
            ]
        )
    assert not (out_bench_dir / "homologation_matrix_report.json").exists()

    # 2. BenchmarkK1K24Report cross-commit via --benchmarks-k1-k24 falha fechado
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(bench_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "out_bench_flag"),
            ]
        )

    # 3. PlatformNativeProbeResult cross-commit via --artifacts-dir falha fechado
    out_probe_dir = tmp_path / "out_probe_dir"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(probe_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_probe_dir),
            ]
        )
    assert not (out_probe_dir / "homologation_matrix_report.json").exists()

    # 4. PlatformNativeProbeResult cross-commit via --platform-j1-j12 falha fechado
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--platform-j1-j12",
                str(probe_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "out_probe_flag"),
            ]
        )

    # 5. Controle positivo: mesmo commit_sha em --commit-sha e nos artefatos passa (rc=0)
    monkeypatch.undo()
    out_ok = tmp_path / "out_matching_commit"
    rc = hom_mod.main(
        [
            "--benchmarks-k1-k24",
            str(bench_file),
            "--platform-j1-j12",
            str(probe_file),
            "--commit-sha",
            other_commit_sha,
            "--output-dir",
            str(out_ok),
        ]
    )
    assert rc == 0
    assert (out_ok / "homologation_matrix_report.json").is_file()


def test_evaluate_homologation_matrix_blocks_cross_commit_evidence_and_benchmark() -> None:
    """Guardrail #1: evidências e BenchmarkK1K24Report de outro commit falham fechado em G0–G11."""
    foreign_commit_sha = "1" * 40
    evidence: list[EvidenceRecord] = []
    for gid in PREREQUISITE_GATE_IDS:
        desc = GATE_CATALOG[gid]
        if gid is GateId.G0:
            evidence.append(
                EvidenceRecord(
                    evidence_id="ev-g0-cross-commit",
                    gate_id=GateId.G0,
                    claimed_state=ChecklistItemState.TESTED_PASS,
                    artifact_sha256=_sha("g0-cross-commit"),
                    artifact_path="artifacts/g0_cross_commit.json",
                    commit_sha=foreign_commit_sha,
                    verifier_id="verificador-independente-ci",
                    command="pytest -v -k g0",
                    summary="Evidência de outro commit em G0.",
                    checklist_id=desc.checklist_id,
                    manifest_ids=desc.manifest_ids,
                )
            )
        elif gid is GateId.G1:
            evidence.append(
                EvidenceRecord(
                    evidence_id="ev-g1-fail-cross-commit",
                    gate_id=GateId.G1,
                    claimed_state=ChecklistItemState.TESTED_FAIL,
                    artifact_sha256=_sha("g1-fail-cross-commit"),
                    artifact_path="artifacts/g1_fail_cross_commit.json",
                    commit_sha=foreign_commit_sha,
                    verifier_id="verificador-independente-ci",
                    command="pytest -v -k g1",
                    summary="Falha real de outro commit em G1.",
                    checklist_id=desc.checklist_id,
                    manifest_ids=desc.manifest_ids,
                )
            )
        else:
            evidence.append(_valid_evidence(gid))

    cross_commit_bench = _make_benchmark_report(
        quadratic_regression_detected=False,
        commit_sha=foreign_commit_sha,
    )

    report = evaluate_homologation_matrix(
        evidence,
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        benchmark_report=cross_commit_bench,
    )

    assert report.gates[GateId.G0].state is ChecklistItemState.BLOCKED
    assert (
        "EVIDENCE_COMMIT_SHA_MISMATCH:ev-g0-cross-commit"
        in report.gates[GateId.G0].blocking_reasons
    )
    assert report.gates[GateId.G1].state is ChecklistItemState.TESTED_FAIL
    assert (
        "EVIDENCE_COMMIT_SHA_MISMATCH:ev-g1-fail-cross-commit"
        in report.gates[GateId.G1].blocking_reasons
    )
    assert report.gates[GateId.G2].state is ChecklistItemState.TESTED_PASS
    assert report.gates[GateId.G11].state is ChecklistItemState.BLOCKED
    assert "G11_BENCHMARK_COMMIT_SHA_MISMATCH" in report.gates[GateId.G11].blocking_reasons
    assert report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert report.g12_homologated is False
    assert report.frozen_allowed is False
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # Preserva TESTED_FAIL em G11 quando benchmark estrangeiro também falha
    failing_cross_bench = _make_benchmark_report(
        quadratic_regression_detected=False,
        failing_case_id="K1",
        commit_sha=foreign_commit_sha,
    )
    fail_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        benchmark_report=failing_cross_bench,
    )
    assert fail_report.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert "G11_BENCHMARK_K1_K24_FAILED" in fail_report.gates[GateId.G11].blocking_reasons
    assert "G11_BENCHMARK_COMMIT_SHA_MISMATCH" in fail_report.gates[GateId.G11].blocking_reasons


def test_homologation_cli_blocks_cross_commit_benchmark_artifact(tmp_path: Path) -> None:
    """Guardrail #1: homologation.main() falha fechado na fronteira CLI ao receber benchmark de outro commit."""
    foreign_commit_sha = "1" * 40
    art_dir = tmp_path / "artifacts_cross_commit"
    art_dir.mkdir(parents=True, exist_ok=True)
    out_dir = tmp_path / "homologation_out_cross_commit"

    bench_report = run_benchmarks_k1_k24(
        str(tmp_path / "work_bench_foreign"),
        commit_sha=foreign_commit_sha,
        verifier_id="cli-cross-commit-bench",
    )
    write_atomic_replace(
        str(art_dir / "benchmarks_k1_k24_report.json"),
        canonical_bytes(bench_report.to_dict()),
    )

    adv_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"cli-cross-adv-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    adv_report = evaluate_adversarial_coverage(adv_results, commit_sha=_COMMIT_SHA)
    write_atomic_replace(
        str(art_dir / "adversarial_coverage_report.json"),
        canonical_bytes(adv_report.to_dict()),
    )

    write_v0617_sha256_manifest(str(art_dir))

    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(art_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir),
            ]
        )

    assert not (out_dir / "homologation_matrix_report.json").exists()


def test_adversarial_coverage_report_rejects_forged_results_and_sha256(
    tmp_path: Path,
) -> None:
    """Guardrail #1: Probe 3a (JSON forjado com 115 NOT_STARTED e report_sha256 falso) falha fechado."""
    base_all_pass = evaluate_adversarial_coverage(
        [
            AdversarialExecutionResult(
                test_id=tid,
                state=AdversarialTestState.TESTED_PASS,
                executed_real=True,
                used_mocks=False,
                evidence_sha256=_sha(f"probe3a-legit-{tid}"),
            )
            for tid in ADVERSARIAL_CATALOG_IDS
        ]
    )

    # 1. Probe 3a: results_by_id todos NOT_STARTED, mas tested_pass_count=115 e report_sha256="a"*64
    forged_probe3a = base_all_pass.to_dict()
    forged_probe3a["results_by_id"] = {
        tid: AdversarialTestState.NOT_STARTED.value for tid in ADVERSARIAL_CATALOG_IDS
    }
    forged_probe3a["report_sha256"] = "a" * 64
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_TUPLES_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_probe3a)

    # 2. priority_pass_count adulterado falha fechado
    forged_priority = base_all_pass.to_dict()
    forged_priority["priority_pass_count"] = 0
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_PRIORITY_PASS_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_priority)

    # 3. coverage_ratio adulterado falha fechado
    forged_ratio = base_all_pass.to_dict()
    forged_ratio["coverage_ratio"] = 0.5
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_COVERAGE_RATIO_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_ratio)

    # 4. report_sha256 forjado sobre relatório de outra forma consistente falha fechado
    forged_sha = base_all_pass.to_dict()
    forged_sha["report_sha256"] = "a" * 64
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_REPORT_SHA256_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_sha)

    # 5. Relatório legítimo 0/115 (115 NOT_STARTED) carregado via loader mantém G11 e G12 bloqueados
    legit_empty = evaluate_adversarial_coverage([])
    loaded_empty = hom_mod._load_adversarial_coverage_report_dict(legit_empty.to_dict())
    empty_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        adversarial_report=loaded_empty,
    )
    assert empty_matrix.gates[GateId.G11].state is ChecklistItemState.BLOCKED
    assert empty_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert empty_matrix.g12_homologated is False

    # 6. CLI homologation.main() rejeita fail-closed o artefato forjado do Probe 3a mesmo com MANIFEST.sha256 válido
    forged_dir = tmp_path / "forged_probe3a_dir"
    forged_dir.mkdir(parents=True, exist_ok=True)
    write_atomic_replace(
        str(forged_dir / "adversarial_coverage_report.json"),
        canonical_bytes(forged_probe3a),
    )
    write_v0617_sha256_manifest(str(forged_dir))
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_TUPLES_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(forged_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "forged_probe3a_out"),
            ]
        )

    # 7. CLI homologation.main(--adversarial-coverage) rejeita report_sha256 forjado
    forged_sha_file = tmp_path / "forged_sha_report.json"
    write_atomic_replace(str(forged_sha_file), canonical_bytes(forged_sha))
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_REPORT_SHA256_MISMATCH):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(forged_sha_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "forged_sha_out"),
            ]
        )


def test_homologation_cli_rejects_forged_adversarial_coverage_report_probe_3a(
    tmp_path: Path,
) -> None:
    """Guardrail #1 (Probe 3a): JSON forjado de AdversarialCoverageReport falha fechado na CLI.

    Se a validação de consistência/SHA-256 em ``AdversarialCoverageReport.__post_init__()`` ou
    ``_load_adversarial_coverage_report_dict()`` for removida ou enfraquecida, este teste
    consumidor falha imediatamente porque ``homologation.main()`` aceitaria o JSON forjado e
    promoveria ``G11`` para ``TESTED_PASS``.
    """
    base_report = evaluate_adversarial_coverage([])
    base_doc = base_report.to_dict()

    # 1. Probe 3a: 115 casos NOT_STARTED em results_by_id, mas tested_pass_count=115 e sha256='a'*64
    forged_probe_3a = dict(base_doc)
    forged_probe_3a.update(
        {
            "executed_real_count": 115,
            "tested_pass_count": 115,
            "tested_fail_count": 0,
            "blocked_count": 0,
            "not_started_count": 0,
            "priority_pass_count": 12,
            "passed_ids": list(ADVERSARIAL_CATALOG_IDS),
            "failed_ids": [],
            "blocked_ids": [],
            "not_started_ids": [],
            "coverage_ratio": 1.0,
            "report_sha256": "a" * 64,
        }
    )

    forged_dir = tmp_path / "probe_3a_dir"
    forged_dir.mkdir(parents=True, exist_ok=True)
    forged_file = forged_dir / "adversarial_coverage_report.json"
    write_atomic_replace(str(forged_file), canonical_bytes(forged_probe_3a))
    write_v0617_sha256_manifest(str(forged_dir))

    out_dir_artifacts = tmp_path / "probe_3a_out_dir"
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_TUPLES_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(forged_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir_artifacts),
            ]
        )
    assert not (out_dir_artifacts / "homologation_matrix_report.json").exists()

    out_dir_flag = tmp_path / "probe_3a_out_flag"
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_TUPLES_MISMATCH):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(forged_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir_flag),
            ]
        )
    assert not (out_dir_flag / "homologation_matrix_report.json").exists()

    # 2. Contagens batem com results_by_id (1 PASS em T-001), mas tuplas passed_ids/not_started_ids divergem
    one_pass_report = evaluate_adversarial_coverage(
        [
            AdversarialExecutionResult(
                test_id="T-001",
                state=AdversarialTestState.TESTED_PASS,
                executed_real=True,
                used_mocks=False,
                evidence_sha256=_sha("probe-3a-t001"),
            )
        ]
    )
    forged_ids_doc = one_pass_report.to_dict()
    forged_ids_doc["passed_ids"] = ["T-002"]
    forged_ids_doc["not_started_ids"] = ["T-001", *ADVERSARIAL_CATALOG_IDS[2:]]
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_TUPLES_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_ids_doc)

    # 3. Tuplas e contagens principais batem, mas priority_pass_count foi inflado
    forged_prio_doc = one_pass_report.to_dict()
    forged_prio_doc["priority_pass_count"] = 12
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_PRIORITY_PASS_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_prio_doc)

    # 4. Tudo bate exceto coverage_ratio forjado
    forged_ratio_doc = one_pass_report.to_dict()
    forged_ratio_doc["coverage_ratio"] = 1.0
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_COVERAGE_RATIO_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(forged_ratio_doc)

    # 5. Fronteira epistêmica vazia/inválida falha fechado
    forged_boundary_doc = one_pass_report.to_dict()
    forged_boundary_doc["epistemic_boundary"] = "   "
    with pytest.raises(IntegrityError, match="INVALID_ADVERSARIAL_EPISTEMIC_BOUNDARY"):
        hom_mod._load_adversarial_coverage_report_dict(forged_boundary_doc)

    # 6. Todos os campos consistentes com results_by_id, mas report_sha256 adulterado falha fechado na CLI
    forged_sha_doc = one_pass_report.to_dict()
    forged_sha_doc["report_sha256"] = "b" * 64
    forged_sha_file = tmp_path / "forged_sha_adversarial_report.json"
    write_atomic_replace(str(forged_sha_file), canonical_bytes(forged_sha_doc))
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_REPORT_SHA256_MISMATCH):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(forged_sha_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "probe_3a_out_sha"),
            ]
        )

    # 7. Relatório autêntico gerado por evaluate_adversarial_coverage() continua sendo aceito
    valid_loaded = hom_mod._load_adversarial_coverage_report_dict(one_pass_report.to_dict())
    assert valid_loaded == one_pass_report


def test_homologation_cli_rejects_symlink_artifacts(tmp_path: Path) -> None:
    """Guardrail #1: CLI rejeita symlinks em arquivos, diretórios e ancestrais (CWE-59)."""
    real_dir = tmp_path / "real_artifacts"
    real_dir.mkdir(parents=True, exist_ok=True)
    bench_report = _make_benchmark_report(quadratic_regression_detected=False)
    real_bench_file = real_dir / "benchmarks_k1_k24_report.json"
    write_atomic_replace(str(real_bench_file), canonical_bytes(bench_report.to_dict()))

    # 1. Arquivo symlink dentro de --artifacts-dir falha fechado
    art_with_symlink = tmp_path / "artifacts_with_symlink"
    art_with_symlink.mkdir(parents=True, exist_ok=True)
    symlink_file = art_with_symlink / "benchmarks_link.json"
    os.symlink(real_bench_file, symlink_file)

    out_dir_1 = tmp_path / "out_symlink_1"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(art_with_symlink),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir_1),
            ]
        )
    assert not (out_dir_1 / "homologation_matrix_report.json").exists()

    # 2. Diretório symlink passado diretamente em --artifacts-dir falha fechado
    symlink_dir = tmp_path / "symlink_artifacts_dir"
    os.symlink(real_dir, symlink_dir)
    out_dir_2 = tmp_path / "out_symlink_2"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(symlink_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir_2),
            ]
        )
    assert not (out_dir_2 / "homologation_matrix_report.json").exists()

    # 3. Arquivo symlink passado em --benchmarks-k1-k24 falha fechado
    out_dir_3 = tmp_path / "out_symlink_3"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(symlink_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir_3),
            ]
        )
    assert not (out_dir_3 / "homologation_matrix_report.json").exists()

    # 4. Diretório contendo symlink passado em --benchmarks-k1-k24 (_resolve_artifact_file) falha fechado
    out_dir_4 = tmp_path / "out_symlink_4"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(art_with_symlink),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dir_4),
            ]
        )
    assert not (out_dir_4 / "homologation_matrix_report.json").exists()

    # 5. Diretório ancestral symlink no caminho do artefato falha fechado
    nested_real = real_dir / "nested"
    nested_real.mkdir(parents=True, exist_ok=True)
    nested_bench = nested_real / "bench.json"
    write_atomic_replace(str(nested_bench), canonical_bytes(bench_report.to_dict()))
    ancestor_via_symlink = symlink_dir / "nested" / "bench.json"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(ancestor_via_symlink),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "out_symlink_5"),
            ]
        )


def test_homologation_cli_rejects_duplicate_schema_shadowing(tmp_path: Path) -> None:
    """Guardrail #1: rejeita shadowing silencioso de schemas duplicados em diretórios e flags."""
    pass_bench = _make_benchmark_report(quadratic_regression_detected=False)
    fail_bench = _make_benchmark_report(quadratic_regression_detected=True)

    # 1. Mesmo --artifacts-dir com a_pass_bench.json e z_fail_bench.json falha fechado
    dup_bench_dir = tmp_path / "dup_bench_dir"
    dup_bench_dir.mkdir(parents=True, exist_ok=True)
    write_atomic_replace(
        str(dup_bench_dir / "a_pass_bench.json"),
        canonical_bytes(pass_bench.to_dict()),
    )
    write_atomic_replace(
        str(dup_bench_dir / "z_fail_bench.json"),
        canonical_bytes(fail_bench.to_dict()),
    )

    out_dup_1 = tmp_path / "out_dup_1"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(dup_bench_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dup_1),
            ]
        )
    assert not (out_dup_1 / "homologation_matrix_report.json").exists()

    # 2. _resolve_artifact_file via --benchmarks-k1-k24 <dir> também rejeita schema duplicado
    out_dup_2 = tmp_path / "out_dup_2"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(dup_bench_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dup_2),
            ]
        )
    assert not (out_dup_2 / "homologation_matrix_report.json").exists()

    # 3. Duplicidade de ADVERSARIAL_CATALOG_SCHEMA entre múltiplos --artifacts-dir falha fechado
    adv_pass = evaluate_adversarial_coverage(
        [
            AdversarialExecutionResult(
                test_id=tid,
                state=AdversarialTestState.TESTED_PASS,
                executed_real=True,
                used_mocks=False,
                evidence_sha256=_sha(f"dup-adv-{tid}"),
            )
            for tid in ADVERSARIAL_CATALOG_IDS
        ],
        commit_sha=_COMMIT_SHA,
    )
    adv_empty = evaluate_adversarial_coverage([], commit_sha=_COMMIT_SHA)

    dir_a = tmp_path / "artifacts_dir_a"
    dir_b = tmp_path / "artifacts_dir_b"
    dir_a.mkdir(parents=True, exist_ok=True)
    dir_b.mkdir(parents=True, exist_ok=True)
    write_atomic_replace(
        str(dir_a / "a_adversarial_pass.json"),
        canonical_bytes(adv_pass.to_dict()),
    )
    write_atomic_replace(
        str(dir_b / "z_adversarial_empty.json"),
        canonical_bytes(adv_empty.to_dict()),
    )

    out_dup_3 = tmp_path / "out_dup_3"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_DUPLICATE_SCHEMA):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(dir_a),
                "--artifacts-dir",
                str(dir_b),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_dup_3),
            ]
        )
    assert not (out_dup_3 / "homologation_matrix_report.json").exists()


def test_homologation_cli_rejects_oversized_artifact_before_full_read(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: artefato acima de DEFAULT_MAX_JSON_BYTES falha via fstat antes de ler RAM."""
    oversized_dir = tmp_path / "oversized_artifacts"
    oversized_dir.mkdir(parents=True, exist_ok=True)
    oversized_file = oversized_dir / "oversized_bench.json"
    with open(oversized_file, "wb") as fh:
        fh.truncate(DEFAULT_MAX_JSON_BYTES + 1)

    read_calls: list[int] = []
    real_os_read = os.read

    def _spy_os_read(fd: int, n: int) -> bytes:
        read_calls.append(n)
        return real_os_read(fd, n)

    monkeypatch.setattr(hom_mod.os, "read", _spy_os_read)

    # 1. Flag direta --benchmarks-k1-k24 falha antes de qualquer os.read()
    out_over_1 = tmp_path / "out_over_1"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(oversized_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_over_1),
            ]
        )
    assert read_calls == []
    assert not (out_over_1 / "homologation_matrix_report.json").exists()

    # 2. Varredura --artifacts-dir falha antes de qualquer os.read()
    out_over_2 = tmp_path / "out_over_2"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(oversized_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_over_2),
            ]
        )
    assert read_calls == []
    assert not (out_over_2 / "homologation_matrix_report.json").exists()

    # 3. Proteção pós-fstat: mesmo que st_size reporte 0, leitura é limitada a max_bytes + 1
    growing_file = tmp_path / "growing_payload.json"
    growing_file.write_bytes(b'{"schema":"x","pad":"' + (b"a" * 200) + b'"}')

    real_fstat = os.fstat

    class _ZeroSizeStat:
        def __init__(self, st: os.stat_result) -> None:
            self.st_mode = st.st_mode
            self.st_size = 0

    monkeypatch.setattr(hom_mod.os, "fstat", lambda fd: _ZeroSizeStat(real_fstat(fd)))
    read_calls.clear()
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_EXCEEDS_MAX_BYTES):
        hom_mod._read_strict_json_object(str(growing_file), max_bytes=64)
    assert sum(read_calls) <= 65


def test_homologation_read_strict_json_rejects_symlink_non_regular_and_oversized_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: _read_strict_json_object() e CLI falham fechados para symlink, não-regular e DoS.

    Se ``assert_safe_path_no_symlinks()``, ``os.O_NOFOLLOW``, a checagem ``stat.S_ISREG`` ou o
    limite prévio ``DEFAULT_MAX_JSON_BYTES`` forem removidos de ``_read_strict_json_object()``,
    este teste consumidor falha imediatamente.
    """
    # 1. Arquivo regular válido no limite exato DEFAULT_MAX_JSON_BYTES é aceito
    prefix = '{"schema":"ok","pad":"'
    suffix = '"}'
    pad_len = DEFAULT_MAX_JSON_BYTES - len(prefix) - len(suffix)
    exact_file = tmp_path / "exact_limit.json"
    exact_file.write_bytes((prefix + ("a" * pad_len) + suffix).encode("utf-8"))
    assert exact_file.stat().st_size == DEFAULT_MAX_JSON_BYTES
    loaded_exact = hom_mod._read_strict_json_object(str(exact_file))
    assert loaded_exact["schema"] == "ok"
    assert len(loaded_exact["pad"]) == pad_len

    # 2. Arquivo acima de DEFAULT_MAX_JSON_BYTES (1 MiB + 1 byte) falha fechado antes da desserialização
    oversized_file = tmp_path / "oversized_artifact.json"
    oversized_file.write_bytes((prefix + ("a" * (pad_len + 1)) + suffix).encode("utf-8"))
    assert oversized_file.stat().st_size == DEFAULT_MAX_JSON_BYTES + 1
    with pytest.raises(
        IntegrityError,
        match=f"{JSON_DOS_LIMIT_EXCEEDED}: {hom_mod.HOMOLOGATION_ARTIFACT_TOO_LARGE}",
    ):
        hom_mod._read_strict_json_object(str(oversized_file))

    # 2b. Consumidor CLI homologation.main(--benchmarks-k1-k24) também falha fechado para arquivo oversized
    with pytest.raises(
        IntegrityError,
        match=f"{JSON_DOS_LIMIT_EXCEEDED}: {hom_mod.HOMOLOGATION_ARTIFACT_TOO_LARGE}",
    ):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(oversized_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "out_oversized_cli"),
            ]
        )

    # 3. Symlink direto para JSON válido falha fechado (direto e via CLI --benchmarks-k1-k24 / --artifacts-dir)
    real_json = tmp_path / "real_target.json"
    real_json.write_text('{"schema":"ok","value":1}', encoding="utf-8")
    sym_file = tmp_path / "symlink_artifact.json"
    os.symlink(real_json, sym_file)
    with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod._read_strict_json_object(str(sym_file))
    with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--benchmarks-k1-k24",
                str(sym_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "out_symlink_flag"),
            ]
        )

    art_dir_with_symlink = tmp_path / "artifacts_with_symlink"
    art_dir_with_symlink.mkdir(parents=True, exist_ok=True)
    os.symlink(real_json, art_dir_with_symlink / "evil_link.json")
    with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(art_dir_with_symlink),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(tmp_path / "out_symlink_dir"),
            ]
        )

    # 4. Diretório ancestral symlink falha fechado
    real_dir = tmp_path / "real_dir"
    real_dir.mkdir(parents=True, exist_ok=True)
    nested_json = real_dir / "nested.json"
    nested_json.write_text('{"schema":"ok"}', encoding="utf-8")
    sym_dir = tmp_path / "sym_dir"
    os.symlink(real_dir, sym_dir)
    with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod._read_strict_json_object(str(sym_dir / "nested.json"))

    # 5. Arquivo não-regular (diretório e FIFO em POSIX) falha fechado via S_ISREG sem bloquear
    with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE):
        hom_mod._read_strict_json_object(str(real_dir))

    if hasattr(os, "mkfifo"):
        fifo_path = tmp_path / "artifact.fifo.json"
        os.mkfifo(fifo_path)
        with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_NOT_REGULAR_FILE):
            hom_mod._read_strict_json_object(str(fifo_path))

    # 6. Flag O_NOFOLLOW passada a os.open() e ELOOP em corrida TOCTOU traduzido para IntegrityError
    real_open = os.open
    observed_flags: list[int] = []

    def _recording_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        observed_flags.append(flags)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", _recording_open)
    assert hom_mod._read_strict_json_object(str(real_json)) == {"schema": "ok", "value": 1}
    assert observed_flags
    if hasattr(os, "O_NOFOLLOW"):
        assert observed_flags[-1] & os.O_NOFOLLOW

    def _eloop_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
        raise OSError(errno.ELOOP, "Too many levels of symbolic links", str(path))

    monkeypatch.setattr(os, "open", _eloop_open)
    with pytest.raises(IntegrityError, match=hom_mod.HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod._read_strict_json_object(str(real_json))
    monkeypatch.setattr(os, "open", real_open)

    # 7. Validações de caminho inválido e max_bytes inválido falham fechado
    with pytest.raises(IntegrityError, match="INVALID_PATH_STRING"):
        hom_mod._read_strict_json_object("")
    with pytest.raises(IntegrityError, match="INVALID_PATH_STRING"):
        hom_mod._read_strict_json_object(str(real_json) + "\x00bad")
    with pytest.raises(IntegrityError, match="INVALID_JSON_MAX_BYTES"):
        hom_mod._read_strict_json_object(str(real_json), max_bytes=0)
    with pytest.raises(IntegrityError, match="INVALID_JSON_MAX_BYTES"):
        hom_mod._read_strict_json_object(str(real_json), max_bytes=True)


def test_g11_blocks_adversarial_coverage_report_missing_or_mismatched_commit_sha() -> None:
    """Guardrail #1: G11 bloqueia AdversarialCoverageReport sem commit_sha ou de outro commit."""
    foreign_commit_sha = "1" * 40
    all_pass_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"adv-commit-bind-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    failing_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=(
                AdversarialTestState.TESTED_FAIL
                if tid == "T-115"
                else AdversarialTestState.TESTED_PASS
            ),
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"adv-commit-fail-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]

    # 1. commit_sha vazio ou malformado falha fechado em evaluate_adversarial_coverage()
    for bad_sha in ("", "   ", "abc123", "z" * 40, "a" * 65):
        with pytest.raises(IntegrityError, match="INVALID_ADVERSARIAL_COMMIT_SHA"):
            evaluate_adversarial_coverage([], commit_sha=bad_sha)

    # 2. Relatório sem commit_sha bloqueia G11 com G11_ADVERSARIAL_COMMIT_SHA_MISSING
    commitless_report = evaluate_adversarial_coverage(all_pass_results)
    assert commitless_report.commit_sha is None
    assert "commit_sha" not in commitless_report.to_dict()

    missing_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        adversarial_report=commitless_report,
    )
    assert missing_matrix.gates[GateId.G11].state is ChecklistItemState.BLOCKED
    assert (
        hom_mod.G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE
        in missing_matrix.gates[GateId.G11].blocking_reasons
    )
    assert missing_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert missing_matrix.g12_homologated is False
    assert missing_matrix.frozen_allowed is False

    # 3. Relatório de outro commit bloqueia G11 com G11_ADVERSARIAL_COMMIT_SHA_MISMATCH
    foreign_report = evaluate_adversarial_coverage(all_pass_results, commit_sha=foreign_commit_sha)
    assert foreign_report.commit_sha == foreign_commit_sha
    assert foreign_report.to_dict()["commit_sha"] == foreign_commit_sha
    assert foreign_report.report_sha256 != commitless_report.report_sha256

    mismatch_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        adversarial_report=foreign_report,
    )
    assert mismatch_matrix.gates[GateId.G11].state is ChecklistItemState.BLOCKED
    assert (
        hom_mod.G11_ADVERSARIAL_COMMIT_SHA_MISMATCH_CODE
        in mismatch_matrix.gates[GateId.G11].blocking_reasons
    )
    assert mismatch_matrix.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert mismatch_matrix.g12_homologated is False

    # 4. Preserva TESTED_FAIL quando há falha adversarial além de commit_sha ausente ou divergente
    fail_commitless = evaluate_adversarial_coverage(failing_results)
    fail_missing_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        adversarial_report=fail_commitless,
    )
    assert fail_missing_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert (
        "G11_ADVERSARIAL_TESTED_FAIL:1/115"
        in fail_missing_matrix.gates[GateId.G11].blocking_reasons
    )
    assert (
        hom_mod.G11_ADVERSARIAL_COMMIT_SHA_MISSING_CODE
        in fail_missing_matrix.gates[GateId.G11].blocking_reasons
    )

    fail_foreign = evaluate_adversarial_coverage(failing_results, commit_sha=foreign_commit_sha)
    fail_mismatch_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        adversarial_report=fail_foreign,
    )
    assert fail_mismatch_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert (
        "G11_ADVERSARIAL_TESTED_FAIL:1/115"
        in fail_mismatch_matrix.gates[GateId.G11].blocking_reasons
    )
    assert (
        hom_mod.G11_ADVERSARIAL_COMMIT_SHA_MISMATCH_CODE
        in fail_mismatch_matrix.gates[GateId.G11].blocking_reasons
    )

    # 5. Adulterar commit_sha no JSON invalida report_sha256 em _load_adversarial_coverage_report_dict()
    tampered_doc = foreign_report.to_dict()
    tampered_doc["commit_sha"] = _COMMIT_SHA
    with pytest.raises(IntegrityError, match=adv_mod.ADVERSARIAL_REPORT_SHA256_MISMATCH):
        hom_mod._load_adversarial_coverage_report_dict(tampered_doc)

    invalid_commit_doc = foreign_report.to_dict()
    invalid_commit_doc["commit_sha"] = "not-a-valid-sha"
    with pytest.raises(IntegrityError, match="INVALID_ADVERSARIAL_COMMIT_SHA"):
        hom_mod._load_adversarial_coverage_report_dict(invalid_commit_doc)

    # 6. Controle positivo: commit_sha coincidente aprova G11=TESTED_PASS e G12=HOMOLOGATED
    matching_report = evaluate_adversarial_coverage(all_pass_results, commit_sha=_COMMIT_SHA)
    reloaded = hom_mod._load_adversarial_coverage_report_dict(matching_report.to_dict())
    assert reloaded.commit_sha == _COMMIT_SHA
    assert reloaded.report_sha256 == matching_report.report_sha256

    ok_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
        trust_store=_DEFAULT_TRUST_STORE,
        expected_commit_sha=_COMMIT_SHA,
        adversarial_report=reloaded,
    )
    assert ok_matrix.gates[GateId.G11].state is ChecklistItemState.TESTED_PASS
    assert ok_matrix.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert ok_matrix.g12_homologated is True


def test_homologation_cli_blocks_cross_commit_or_commitless_adversarial_report(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: homologation.main() rejeita relatório adversarial sem commit_sha ou de outro commit."""
    foreign_commit_sha = "1" * 40
    all_pass_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"cli-adv-commit-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]

    commitless_report = evaluate_adversarial_coverage(all_pass_results)
    foreign_report = evaluate_adversarial_coverage(all_pass_results, commit_sha=foreign_commit_sha)
    matching_report = evaluate_adversarial_coverage(all_pass_results, commit_sha=_COMMIT_SHA)

    commitless_dir = tmp_path / "adv_commitless_dir"
    commitless_dir.mkdir(parents=True, exist_ok=True)
    commitless_file = commitless_dir / "adversarial_coverage_report.json"
    write_atomic_replace(str(commitless_file), canonical_bytes(commitless_report.to_dict()))
    write_v0617_sha256_manifest(str(commitless_dir))

    foreign_dir = tmp_path / "adv_foreign_dir"
    foreign_dir.mkdir(parents=True, exist_ok=True)
    foreign_file = foreign_dir / "adversarial_coverage_report.json"
    write_atomic_replace(str(foreign_file), canonical_bytes(foreign_report.to_dict()))
    write_v0617_sha256_manifest(str(foreign_dir))

    matching_dir = tmp_path / "adv_matching_dir"
    matching_dir.mkdir(parents=True, exist_ok=True)
    matching_file = matching_dir / "adversarial_coverage_report.json"
    write_atomic_replace(str(matching_file), canonical_bytes(matching_report.to_dict()))
    write_v0617_sha256_manifest(str(matching_dir))

    def _forbid_matrix_eval(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(
            "evaluate_homologation_matrix não deve ser chamado com relatório adversarial sem commit_sha ou cross-commit"
        )

    monkeypatch.setattr(hom_mod, "evaluate_homologation_matrix", _forbid_matrix_eval)

    # 1. Relatório sem commit_sha via --artifacts-dir falha fechado
    out_1 = tmp_path / "out_commitless_dir"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(commitless_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_1),
            ]
        )
    assert not (out_1 / "homologation_matrix_report.json").exists()

    # 2. Relatório sem commit_sha via --adversarial-coverage falha fechado
    out_2 = tmp_path / "out_commitless_flag"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(commitless_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_2),
            ]
        )
    assert not (out_2 / "homologation_matrix_report.json").exists()

    # 3. Relatório cross-commit via --artifacts-dir falha fechado
    out_3 = tmp_path / "out_foreign_dir"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(foreign_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_3),
            ]
        )
    assert not (out_3 / "homologation_matrix_report.json").exists()

    # 4. Relatório cross-commit via --adversarial-coverage falha fechado
    out_4 = tmp_path / "out_foreign_flag"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(foreign_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_4),
            ]
        )
    assert not (out_4 / "homologation_matrix_report.json").exists()

    # 5. Controle positivo: relatório com commit_sha coincidente passa e aprova G11=TESTED_PASS
    monkeypatch.undo()
    out_ok = tmp_path / "out_matching"
    rc = hom_mod.main(
        [
            "--artifacts-dir",
            str(matching_dir),
            "--commit-sha",
            _COMMIT_SHA,
            "--output-dir",
            str(out_ok),
        ]
    )
    assert rc == 0
    consolidated = strict_json_loads(
        (out_ok / "homologation_matrix_report.json").read_text(encoding="utf-8")
    )
    assert isinstance(consolidated, dict)
    assert consolidated["gates"]["G11"]["state"] == ChecklistItemState.TESTED_PASS.value
    assert consolidated["adversarial_coverage"]["commit_sha"] == _COMMIT_SHA


def test_homologation_cli_rejects_commitless_or_mismatched_adversarial_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1: homologation.main() exige commit_sha válido e aderente no JSON adversarial."""
    other_commit_sha = "1" * 40
    all_pass_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=_sha(f"cli-adv-commit-strict-{tid}"),
        )
        for tid in ADVERSARIAL_CATALOG_IDS
    ]
    commitless_report = evaluate_adversarial_coverage(all_pass_results)
    base_doc = commitless_report.to_dict()
    assert "commit_sha" not in base_doc

    mismatched_report = evaluate_adversarial_coverage(all_pass_results, commit_sha=other_commit_sha)
    matching_report = evaluate_adversarial_coverage(all_pass_results, commit_sha=_COMMIT_SHA)

    # 1. JSON sem commit_sha
    commitless_dir = tmp_path / "adv_commitless_dir"
    commitless_dir.mkdir(parents=True, exist_ok=True)
    commitless_file = commitless_dir / "adversarial_coverage_report.json"
    write_atomic_replace(str(commitless_file), canonical_bytes(base_doc))
    write_v0617_sha256_manifest(str(commitless_dir))

    # 2. JSON com commit_sha inválido (não-hex / vazio)
    invalid_sha_file = tmp_path / "adv_invalid_sha.json"
    write_atomic_replace(
        str(invalid_sha_file),
        canonical_bytes({**base_doc, "commit_sha": "not-a-valid-sha"}),
    )

    # 3. JSON com commit_sha de outro commit
    mismatched_dir = tmp_path / "adv_mismatched_dir"
    mismatched_dir.mkdir(parents=True, exist_ok=True)
    mismatched_file = mismatched_dir / "adversarial_coverage_report.json"
    write_atomic_replace(
        str(mismatched_file),
        canonical_bytes(mismatched_report.to_dict()),
    )
    write_v0617_sha256_manifest(str(mismatched_dir))

    # 4. JSON válido com commit_sha aderente ao --commit-sha da CLI
    matching_dir = tmp_path / "adv_matching_dir"
    matching_dir.mkdir(parents=True, exist_ok=True)
    matching_file = matching_dir / "adversarial_coverage_report.json"
    write_atomic_replace(
        str(matching_file),
        canonical_bytes(matching_report.to_dict()),
    )
    write_v0617_sha256_manifest(str(matching_dir))

    def _forbid_g11_conversion(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(
            "_adversarial_report_to_g11_evidence não deve ser chamado quando commit_sha está ausente ou diverge"
        )

    def _forbid_matrix_eval(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError(
            "evaluate_homologation_matrix não deve ser chamado quando commit_sha está ausente ou diverge"
        )

    monkeypatch.setattr(hom_mod, "_adversarial_report_to_g11_evidence", _forbid_g11_conversion)
    monkeypatch.setattr(hom_mod, "evaluate_homologation_matrix", _forbid_matrix_eval)

    # 1a. Sem commit_sha via --artifacts-dir falha fechado antes de _adversarial_report_to_g11_evidence()
    out_commitless_dir = tmp_path / "out_commitless_dir"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(commitless_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_commitless_dir),
            ]
        )
    assert not (out_commitless_dir / "homologation_matrix_report.json").exists()

    # 1b. Sem commit_sha via --adversarial-coverage falha fechado
    out_commitless_flag = tmp_path / "out_commitless_flag"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_ADVERSARIAL_COMMIT_SHA_MISSING):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(commitless_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_commitless_flag),
            ]
        )
    assert not (out_commitless_flag / "homologation_matrix_report.json").exists()

    # 2. commit_sha malformado via --adversarial-coverage falha fechado
    out_invalid_flag = tmp_path / "out_invalid_flag"
    with pytest.raises(IntegrityError, match="INVALID_ADVERSARIAL_COMMIT_SHA"):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(invalid_sha_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_invalid_flag),
            ]
        )
    assert not (out_invalid_flag / "homologation_matrix_report.json").exists()

    # 3a. commit_sha divergente via --artifacts-dir falha fechado
    out_mismatch_dir = tmp_path / "out_mismatch_dir"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--artifacts-dir",
                str(mismatched_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_mismatch_dir),
            ]
        )
    assert not (out_mismatch_dir / "homologation_matrix_report.json").exists()

    # 3b. commit_sha divergente via --adversarial-coverage falha fechado
    out_mismatch_flag = tmp_path / "out_mismatch_flag"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_CLI_COMMIT_SHA_MISMATCH):
        hom_mod.main(
            [
                "--adversarial-coverage",
                str(mismatched_file),
                "--commit-sha",
                _COMMIT_SHA,
                "--output-dir",
                str(out_mismatch_flag),
            ]
        )
    assert not (out_mismatch_flag / "homologation_matrix_report.json").exists()

    # 4. Controle positivo: commit_sha aderente passa via --artifacts-dir e --adversarial-coverage
    monkeypatch.undo()
    out_ok_dir = tmp_path / "out_ok_dir"
    rc_dir = hom_mod.main(
        [
            "--artifacts-dir",
            str(matching_dir),
            "--commit-sha",
            _COMMIT_SHA,
            "--output-dir",
            str(out_ok_dir),
        ]
    )
    assert rc_dir == 0
    assert (out_ok_dir / "homologation_matrix_report.json").is_file()

    out_ok_flag = tmp_path / "out_ok_flag"
    rc_flag = hom_mod.main(
        [
            "--adversarial-coverage",
            str(matching_file),
            "--commit-sha",
            _COMMIT_SHA,
            "--output-dir",
            str(out_ok_flag),
        ]
    )
    assert rc_flag == 0
    assert (out_ok_flag / "homologation_matrix_report.json").is_file()


def test_homologation_cli_g9_signed_platform_matrix_with_trust_store_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guardrail #1 (E2E CLI sob python3 -O): benchmarks_and_platform_j --sign-ephemeral --emit-trust-store-entry -> homologation --trust-store.

    Verifica:
      1. Cadeia CLI completa para as 4 plataformas reais (linux_ext4, linux_xfs, macos_apfs, windows_ntfs)
         promove G9 == TESTED_PASS (4/4) mantendo G12 == BLOCKED, g12_homologated is False,
         G2/G10 não promovidos e agi_status == NOT_DEMONSTRATED.
      2. Omissão de --trust-store falha fechado em G9 (BLOCKED, 0/4 plataformas em TESTED_PASS),
         mesmo quando platform_j_trust_store_entry.json está presente dentro de --artifacts-dir.
      3. --trust-store corrompido (JSON inválido, symlink, papel proibido G12/G2/G10 ou chave divergente)
         falha fechado sem promover G9 ou G12.
      4. --emit-trust-store-entry sem --sign-ephemeral falha fechado.
    """
    from arkhe_runtime.ledger_v0616 import benchmarks_and_platform_j as bpj_mod

    platforms: tuple[tuple[str, str, str], ...] = (
        ("linux_ext4", "ext4", "posix"),
        ("linux_xfs", "xfs", "posix"),
        ("macos_apfs", "apfs", "posix"),
        ("windows_ntfs", "ntfs", "nt"),
    )

    # 1. Negativo: --emit-trust-store-entry sem --sign-ephemeral falha fechado
    with pytest.raises(
        IntegrityError, match=bpj_mod.EMIT_TRUST_STORE_ENTRY_REQUIRES_SIGN_EPHEMERAL
    ):
        bpj_mod.main(
            [
                "--mode",
                "platform-j",
                "--commit-sha",
                _COMMIT_SHA,
                "--work-dir",
                str(tmp_path / "no_sign_work"),
                "--output-dir",
                str(tmp_path / "no_sign_out"),
                "--verifier-id",
                "ci-github-actions-linux_ext4",
                "--emit-trust-store-entry",
            ]
        )

    artifact_dirs: list[Path] = []
    trust_store_files: list[Path] = []

    for plat_id, fs_name, target_os in platforms:
        work_dir = tmp_path / f"work_{plat_id}"
        out_dir = tmp_path / f"out_{plat_id}"
        monkeypatch.setattr(
            bpj_mod,
            "detect_native_filesystem_type",
            lambda _path, _fs=fs_name: _fs,
        )
        monkeypatch.setattr(
            bpj_mod,
            "_detect_native_os_name",
            lambda _os=target_os: _os,
        )
        rc_probe = bpj_mod.main(
            [
                "--mode",
                "platform-j",
                "--commit-sha",
                _COMMIT_SHA,
                "--work-dir",
                str(work_dir),
                "--output-dir",
                str(out_dir),
                "--verifier-id",
                f"ci-github-actions-{plat_id}",
                "--sign-ephemeral",
                "--emit-trust-store-entry",
            ]
        )
        assert rc_probe == 0
        ts_entry_file = out_dir / bpj_mod.PLATFORM_J_TRUST_STORE_ENTRY_FILENAME
        assert ts_entry_file.is_file()
        ts_doc = strict_json_loads(ts_entry_file.read_text(encoding="utf-8"))
        assert isinstance(ts_doc, dict)
        assert ts_doc["schema"] == hom_mod.TRUST_STORE_SCHEMA
        assert len(ts_doc["principals"]) == 1
        principal_rec = next(iter(ts_doc["principals"].values()))
        assert principal_rec["roles"] == ["m4_gate"]
        assert "private_key" not in str(ts_doc).lower()
        mf_in = verify_v0617_sha256_manifest(str(out_dir))
        assert bpj_mod.PLATFORM_J_TRUST_STORE_ENTRY_FILENAME in mf_in.verified_files
        assert not mf_in.unmanifested_files
        artifact_dirs.append(out_dir)
        trust_store_files.append(ts_entry_file)

    monkeypatch.undo()

    # 2. Caminho feliz: consolidação CLI com --artifacts-dir + --trust-store para as 4 plataformas
    out_consolidated = tmp_path / "consolidated_pass"
    cli_args: list[str] = ["--commit-sha", _COMMIT_SHA]
    for art_dir in artifact_dirs:
        cli_args.extend(["--artifacts-dir", str(art_dir)])
    for ts_file in trust_store_files:
        cli_args.extend(["--trust-store", str(ts_file)])
    cli_args.extend(
        [
            "--output-dir",
            str(out_consolidated),
            "--verifier-id",
            "ci-github-actions-aaca-v0617-evidence-only",
        ]
    )
    rc_consolidate = hom_mod.main(cli_args)
    assert rc_consolidate == 0

    mf_out = verify_v0617_sha256_manifest(str(out_consolidated))
    assert mf_out.verified_files
    assert not mf_out.unmanifested_files
    assert not mf_out.warnings

    report = strict_json_loads(
        (out_consolidated / "homologation_matrix_report.json").read_text(encoding="utf-8")
    )
    assert isinstance(report, dict)
    assert report["gates"]["G9"]["state"] == ChecklistItemState.TESTED_PASS.value
    for plat_id, _fs_name, _target_os in platforms:
        assert report["g9_platform_matrix"][plat_id] == ChecklistItemState.TESTED_PASS.value
    assert report["gates"]["G12"]["state"] == ChecklistItemState.BLOCKED.value
    assert report["g12_homologated"] is False
    assert report["gates"]["G2"]["state"] != ChecklistItemState.TESTED_PASS.value
    assert report["gates"]["G10"]["state"] != ChecklistItemState.TESTED_PASS.value
    assert report["agi_status"] == AGI_STATUS_NOT_DEMONSTRATED

    # 3. Negativo: omitir --trust-store mantém G9 BLOCKED (0/4 TESTED_PASS), sem auto-trust
    out_no_ts = tmp_path / "consolidated_no_trust_store"
    no_ts_args: list[str] = ["--commit-sha", _COMMIT_SHA]
    for art_dir in artifact_dirs:
        no_ts_args.extend(["--artifacts-dir", str(art_dir)])
    no_ts_args.extend(["--output-dir", str(out_no_ts)])
    rc_no_ts = hom_mod.main(no_ts_args)
    assert rc_no_ts == 0
    report_no_ts = strict_json_loads(
        (out_no_ts / "homologation_matrix_report.json").read_text(encoding="utf-8")
    )
    assert isinstance(report_no_ts, dict)
    assert report_no_ts["gates"]["G9"]["state"] == ChecklistItemState.BLOCKED.value
    for plat_id, _fs_name, _target_os in platforms:
        assert report_no_ts["g9_platform_matrix"][plat_id] == ChecklistItemState.BLOCKED.value
        assert (
            f"G9_PLATFORM_ATTESTATION_INVALID:{plat_id}"
            in report_no_ts["gates"]["G9"]["blocking_reasons"]
        )
    assert report_no_ts["gates"]["G12"]["state"] == ChecklistItemState.BLOCKED.value
    assert report_no_ts["g12_homologated"] is False

    # 4. Negativo: --trust-store corrompido (JSON malformado) falha fechado antes de gravar relatório
    corrupted_ts = tmp_path / "corrupted_trust_store.json"
    corrupted_ts.write_text("{not-valid-json", encoding="utf-8")
    out_corrupted = tmp_path / "consolidated_corrupted"
    with pytest.raises(IntegrityError):
        hom_mod.main(
            [
                "--commit-sha",
                _COMMIT_SHA,
                "--artifacts-dir",
                str(artifact_dirs[0]),
                "--trust-store",
                str(corrupted_ts),
                "--output-dir",
                str(out_corrupted),
            ]
        )
    assert not (out_corrupted / "homologation_matrix_report.json").exists()

    # 5. Negativo: --trust-store via symlink falha fechado (CWE-59)
    symlink_ts = tmp_path / "symlink_trust_store.json"
    os.symlink(trust_store_files[0], symlink_ts)
    out_symlink = tmp_path / "consolidated_symlink"
    with pytest.raises(IntegrityError, match=HOMOLOGATION_ARTIFACT_SYMLINK_REJECTED):
        hom_mod.main(
            [
                "--commit-sha",
                _COMMIT_SHA,
                "--artifacts-dir",
                str(artifact_dirs[0]),
                "--trust-store",
                str(symlink_ts),
                "--output-dir",
                str(out_symlink),
            ]
        )
    assert not (out_symlink / "homologation_matrix_report.json").exists()

    # 6. Negativo: disciplina epistêmica — papel fora de m4_gate (G12/G2/G10) falha fechado
    for forbidden_role in ("recovery_approver", "adjudicator", "anchor_authority"):
        rogue_signer = PrincipalSigner.generate(f"rogue-{forbidden_role}", forbidden_role)
        rogue_ts = AuthorityTrustStore()
        rogue_ts.register_principal(
            principal_id=rogue_signer.principal_id,
            public_key_hex=rogue_signer.public_key_hex(),
            roles=[forbidden_role],
            active=True,
        )
        rogue_file = tmp_path / f"rogue_{forbidden_role}_ts.json"
        write_atomic_replace(str(rogue_file), canonical_bytes(rogue_ts.to_dict()))
        out_rogue = tmp_path / f"consolidated_rogue_{forbidden_role}"
        with pytest.raises(
            IntegrityError, match=hom_mod.HOMOLOGATION_CLI_TRUST_STORE_SCOPE_VIOLATION
        ):
            hom_mod.main(
                [
                    "--commit-sha",
                    _COMMIT_SHA,
                    "--artifacts-dir",
                    str(artifact_dirs[0]),
                    "--trust-store",
                    str(rogue_file),
                    "--output-dir",
                    str(out_rogue),
                ]
            )
        assert not (out_rogue / "homologation_matrix_report.json").exists()

    # 7. Negativo: chave pública Ed25519 válida mas divergente bloqueia G9 fail-closed
    wrong_key_signer = PrincipalSigner.generate("cli-platform-j-m4-gate:wrong-key", "m4_gate")
    wrong_ts = AuthorityTrustStore()
    wrong_ts.register_principal(
        principal_id=wrong_key_signer.principal_id,
        public_key_hex=wrong_key_signer.public_key_hex(),
        roles=["m4_gate"],
        active=True,
    )
    wrong_ts_file = tmp_path / "wrong_key_trust_store.json"
    write_atomic_replace(str(wrong_ts_file), canonical_bytes(wrong_ts.to_dict()))
    out_wrong_key = tmp_path / "consolidated_wrong_key"
    rc_wrong = hom_mod.main(
        [
            "--commit-sha",
            _COMMIT_SHA,
            "--artifacts-dir",
            str(artifact_dirs[0]),
            "--artifacts-dir",
            str(artifact_dirs[1]),
            "--artifacts-dir",
            str(artifact_dirs[2]),
            "--artifacts-dir",
            str(artifact_dirs[3]),
            "--trust-store",
            str(wrong_ts_file),
            "--output-dir",
            str(out_wrong_key),
        ]
    )
    assert rc_wrong == 0
    report_wrong = strict_json_loads(
        (out_wrong_key / "homologation_matrix_report.json").read_text(encoding="utf-8")
    )
    assert isinstance(report_wrong, dict)
    assert report_wrong["gates"]["G9"]["state"] == ChecklistItemState.BLOCKED.value
    for plat_id, _fs_name, _target_os in platforms:
        assert report_wrong["g9_platform_matrix"][plat_id] == ChecklistItemState.BLOCKED.value
    assert report_wrong["gates"]["G12"]["state"] == ChecklistItemState.BLOCKED.value
