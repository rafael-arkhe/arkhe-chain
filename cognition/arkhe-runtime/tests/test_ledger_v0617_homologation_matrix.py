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
    NCA_001_CONTROLLED_PROFILE,
    PLATFORM_J1_J12_IDS,
    SUITE_I_IMPLEMENTED_IDS,
    SUPPORTED_G9_REAL_FILESYSTEMS,
    AdjudicationError,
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
    GATE_CATALOG,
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


def _all_four_g9_platforms() -> list[PlatformDurabilityEvidence]:
    return [
        PlatformDurabilityEvidence(
            platform_id=plat,
            state=ChecklistItemState.TESTED_PASS,
            artifact_sha256=_sha(f"g9-{plat}"),
            commit_sha=_COMMIT_SHA,
            verifier_id=f"runner-{plat}",
            notes=f"Durabilidade e trava verificadas em {plat}.",
        )
        for plat in REQUIRED_G9_PLATFORMS
    ]


def _all_prereq_passing_evidence() -> list[EvidenceRecord]:
    return [_valid_evidence(gid) for gid in PREREQUISITE_GATE_IDS]


def _valid_independent_g12_approval(*, approved_for_freeze: bool = False) -> G12ApprovalRecord:
    return G12ApprovalRecord(
        author_id="autora-engenharia",
        executor_id="executor-ci-dedicado",
        approver_id="auditora-independente-g12",
        scope_statement=(
            "Escopo restrito ao LedgerV0616 em filesystems locais suportados; "
            "NFS/SMB = NOT_ESTABLISHED; AGI = NOT_DEMONSTRATED."
        ),
        artifact_sha256=_sha("g12-approval"),
        commit_sha=_COMMIT_SHA,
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
    )
    assert tested_report.readiness_status is ReleaseReadinessStatus.INTEGRATION_TESTS_PASSED
    assert tested_report.g12_homologated is False
    assert tested_report.frozen_allowed is False

    # 3. HOMOLOGATED_WITH_SCOPE (G0–G11 TESTED_PASS + aprovação independente, approved_for_freeze=False)
    homologated_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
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
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
        nca001_adapter=controlled_adapter,
        platform_lock_result=(lock_status, lock_matrix, lock_detail),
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


def _signed_four_g9_platforms(
    signer: PrincipalSigner,
    *,
    commit_sha: str = _COMMIT_SHA,
) -> list[PlatformDurabilityEvidence]:
    evidences: list[PlatformDurabilityEvidence] = []
    for plat in REQUIRED_G9_PLATFORMS:
        probe_sha = _sha(f"g9-signed-{plat}")
        att = sign_platform_attestation(
            os_name="nt" if plat == "windows_ntfs" else "posix",
            platform_info=f"Runner-{plat}",
            commit_sha=commit_sha,
            executed=True,
            passed=True,
            lock_probe_sha256=probe_sha,
            signer=signer,
        )
        evidences.append(
            PlatformDurabilityEvidence(
                platform_id=plat,
                state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=probe_sha,
                commit_sha=commit_sha,
                verifier_id=f"runner-{plat}",
                notes=f"Durabilidade assinada Ed25519 verificada em {plat}.",
                signed_attestation=att,
            )
        )
    return evidences


def _signed_independent_g12_approval(
    signer: PrincipalSigner,
    *,
    approved_for_freeze: bool = False,
    commit_sha: str = _COMMIT_SHA,
) -> G12ApprovalRecord:
    return sign_g12_approval(
        author_id="autora-engenharia",
        executor_id="executor-ci-dedicado",
        approver_id="auditora-independente-g12",
        scope_statement=(
            "Escopo restrito ao LedgerV0616 em filesystems locais suportados; "
            "NFS/SMB = NOT_ESTABLISHED; AGI = NOT_DEMONSTRATED."
        ),
        artifact_sha256=_sha("g12-approval-signed"),
        commit_sha=commit_sha,
        signer=signer,
        approved_for_freeze=approved_for_freeze,
    )


def test_homologation_matrix_strict_signed_mode_blocks_unsigned_g9_and_g12() -> None:
    """Modo estrito (require_signed_attestations=True ou trust_store fornecido) rejeita G9 e G12 sem assinatura Ed25519."""
    signers, ts = _make_real_pki()

    # 1. require_signed_attestations=True sem trust_store bloqueia G9 e G12 fail-closed
    no_ts_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        require_signed_attestations=True,
    )
    assert no_ts_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert no_ts_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert no_ts_report.g12_homologated is False
    assert no_ts_report.frozen_allowed is False
    for plat in REQUIRED_G9_PLATFORMS:
        assert (
            f"G9_PLATFORM_TRUST_STORE_REQUIRED:{plat}"
            in no_ts_report.gates[GateId.G9].blocking_reasons
        )
    assert "G12_APPROVAL_TRUST_STORE_REQUIRED" in no_ts_report.gates[GateId.G12].blocking_reasons
    assert "G12_APPROVAL_SIGNATURE_REQUIRED" in no_ts_report.gates[GateId.G12].blocking_reasons

    # 2. require_signed_attestations=True com trust_store rejeita G9 e G12 não assinados
    unsigned_strict = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert unsigned_strict.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert unsigned_strict.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert unsigned_strict.g12_homologated is False
    assert unsigned_strict.frozen_allowed is False
    for plat in REQUIRED_G9_PLATFORMS:
        assert (
            f"G9_PLATFORM_SIGNATURE_REQUIRED:{plat}"
            in unsigned_strict.gates[GateId.G9].blocking_reasons
        )
    assert "G12_APPROVAL_SIGNATURE_REQUIRED" in unsigned_strict.gates[GateId.G12].blocking_reasons

    # 3. Fornecer trust_store ativa verificação estrita mesmo com require_signed_attestations=False
    implicit_strict = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=ts,
    )
    assert implicit_strict.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert implicit_strict.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert implicit_strict.g12_homologated is False
    assert implicit_strict.frozen_allowed is False

    # 4. G9 assinado + G12 não assinado -> G9 passa, G12 bloqueado
    g9_ok_g12_unsigned = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_signed_four_g9_platforms(signers["m4_gate"]),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert g9_ok_g12_unsigned.gates[GateId.G9].state is ChecklistItemState.TESTED_PASS
    assert g9_ok_g12_unsigned.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert (
        "G12_APPROVAL_SIGNATURE_REQUIRED" in g9_ok_g12_unsigned.gates[GateId.G12].blocking_reasons
    )
    assert g9_ok_g12_unsigned.g12_homologated is False

    # 5. Tipo inválido de require_signed_attestations falha fechado
    with pytest.raises(IntegrityError, match="REQUIRE_SIGNED_ATTESTATIONS_MUST_BE_BOOL"):
        evaluate_homologation_matrix(
            _all_prereq_passing_evidence(),
            require_signed_attestations="true",  # type: ignore[arg-type]
        )


def test_homologation_matrix_strict_signed_mode_accepts_valid_ed25519_and_rejects_tampering() -> (
    None
):
    """Modo estrito aceita G9/G12 com assinaturas Ed25519 válidas e rejeita adulteração, papel inválido ou revogação."""
    signers, ts = _make_real_pki()
    signed_g9 = _signed_four_g9_platforms(signers["m4_gate"])
    signed_g12 = _signed_independent_g12_approval(signers["approver"], approved_for_freeze=True)

    verified_g12 = verify_g12_approval(signed_g12, ts, expected_commit_sha=_COMMIT_SHA)
    assert verified_g12 == signed_g12
    assert verified_g12.to_dict()["signature_ed25519"] == signed_g12.signature_ed25519

    # 1. Caminho feliz: G9 e G12 assinados em Ed25519 -> FROZEN com AGI=NOT_DEMONSTRATED
    ok_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=signed_g9,
        g12_approval=signed_g12,
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
        require_signed_attestations=True,
    )
    assert ok_report.gates[GateId.G9].state is ChecklistItemState.TESTED_PASS
    assert ok_report.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert ok_report.readiness_status is ReleaseReadinessStatus.FROZEN
    assert ok_report.g12_homologated is True
    assert ok_report.frozen_allowed is True
    assert ok_report.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    # 2. Assinatura adulterada em G12 -> bloqueio fail-closed
    tampered_g12 = G12ApprovalRecord(
        author_id=signed_g12.author_id,
        executor_id=signed_g12.executor_id,
        approver_id=signed_g12.approver_id,
        scope_statement="Escopo adulterado pós-assinatura",
        artifact_sha256=signed_g12.artifact_sha256,
        commit_sha=signed_g12.commit_sha,
        approved_for_freeze=True,
        signer_principal_id=signed_g12.signer_principal_id,
        signer_role=signed_g12.signer_role,
        signature_ed25519=signed_g12.signature_ed25519,
    )
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        verify_g12_approval(tampered_g12, ts)

    tampered_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=signed_g9,
        g12_approval=tampered_g12,
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert tampered_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert any(
        r.startswith("G12_APPROVAL_SIGNATURE_INVALID:")
        for r in tampered_report.gates[GateId.G12].blocking_reasons
    )
    assert tampered_report.g12_homologated is False

    # 3. Papel não autorizado (observer) assinando G12 -> bloqueio fail-closed
    unauthorized_g12 = _signed_independent_g12_approval(signers["observer"])
    unauth_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=signed_g9,
        g12_approval=unauthorized_g12,
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert unauth_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert any("UNAUTHORIZED_ROLE" in r for r in unauth_report.gates[GateId.G12].blocking_reasons)
    assert unauth_report.g12_homologated is False

    # 4. Autor tentando assinar G12 usando sua própria chave -> G12_SIGNER_SELF_APPROVAL_FORBIDDEN
    self_signed_g12 = sign_g12_approval(
        author_id=signers["approver"].principal_id,
        executor_id="executor-ci-dedicado",
        approver_id="auditora-terceira",
        scope_statement="Tentativa de auto-assinatura pelo autor.",
        artifact_sha256=_sha("g12-self-sign"),
        commit_sha=_COMMIT_SHA,
        signer=signers["approver"],
        approved_for_freeze=True,
    )
    with pytest.raises(IntegrityError, match="G12_SIGNER_SELF_APPROVAL_FORBIDDEN"):
        verify_g12_approval(self_signed_g12, ts)

    # 5. G9 com lock_probe_sha256 divergente de artifact_sha256 -> G9 bloqueado
    mismatched_g9 = [
        PlatformDurabilityEvidence(
            platform_id=ev.platform_id,
            state=ev.state,
            artifact_sha256=_sha("other-hash")
            if ev.platform_id == "linux_xfs"
            else ev.artifact_sha256,
            commit_sha=ev.commit_sha,
            verifier_id=ev.verifier_id,
            notes=ev.notes,
            signed_attestation=ev.signed_attestation,
        )
        for ev in signed_g9
    ]
    mismatch_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=mismatched_g9,
        g12_approval=signed_g12,
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert mismatch_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert (
        "G9_PLATFORM_ATTESTATION_SHA256_MISMATCH:linux_xfs"
        in mismatch_report.gates[GateId.G9].blocking_reasons
    )
    assert mismatch_report.g12_homologated is False

    # 6. G9 windows_ntfs assinado com os_name="posix" -> rejeitado por OS mismatch
    wrong_os_att = sign_platform_attestation(
        os_name="posix",
        platform_info="Spoofed-Windows-From-Linux",
        commit_sha=_COMMIT_SHA,
        executed=True,
        passed=True,
        lock_probe_sha256=_sha("g9-wrong-os"),
        signer=signers["m4_gate"],
    )
    wrong_os_g9 = [
        (
            PlatformDurabilityEvidence(
                platform_id="windows_ntfs",
                state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=_sha("g9-wrong-os"),
                commit_sha=_COMMIT_SHA,
                verifier_id="runner-windows_ntfs",
                signed_attestation=wrong_os_att,
            )
            if ev.platform_id == "windows_ntfs"
            else ev
        )
        for ev in signed_g9
    ]
    wrong_os_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=wrong_os_g9,
        g12_approval=signed_g12,
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert wrong_os_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
    assert any(
        "PLATFORM_ATTESTATION_OS_MISMATCH" in r
        for r in wrong_os_report.gates[GateId.G9].blocking_reasons
    )
    assert wrong_os_report.g12_homologated is False

    # 7. Revogação do aprovador bloqueia G12 fail-closed
    ts.revoke_principal(signers["approver"].principal_id)
    revoked_report = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=signed_g9,
        g12_approval=signed_g12,
        trust_store=ts,
        require_signed_attestations=True,
    )
    assert revoked_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert any("REVOKED_PRINCIPAL" in r for r in revoked_report.gates[GateId.G12].blocking_reasons)
    assert revoked_report.g12_homologated is False


def _make_benchmark_report(
    *,
    quadratic_regression_detected: bool = False,
    failing_case_id: str | None = None,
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
        commit_sha=_COMMIT_SHA,
        verifier_id="verificador-bench-k1-k24",
    )


def _make_platform_probe(fs_type: str) -> PlatformNativeProbeResult:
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
    )


def test_homologation_matrix_g11_fails_on_quadratic_regression_and_benchmark_failure() -> None:
    """Guardrail #1: quadratic_regression_detected=True reprova G11, anexa SHA-256 e bloqueia G12."""
    quad_bench = _make_benchmark_report(quadratic_regression_detected=True)
    assert quad_bench.quadratic_regression_detected is True
    assert quad_bench.all_passed is False

    quad_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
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
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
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
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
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
    overlay_probe = _make_platform_probe("overlay")
    assert overlay_probe.g9_promotable is False
    assert overlay_probe.detected_filesystem == "overlay"

    overlay_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=_all_four_g9_platforms(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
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

    # 4 sondas nativas válidas (ext4, xfs, apfs, ntfs) promovem G9 sem precisar de g9_platforms manual
    four_probes = tuple(_make_platform_probe(fs) for fs in sorted(SUPPORTED_G9_REAL_FILESYSTEMS))
    promoted_matrix = evaluate_homologation_matrix(
        _all_prereq_passing_evidence(),
        g9_platforms=(),
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=False),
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
        g12_approval=_valid_independent_g12_approval(approved_for_freeze=True),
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
    adv_report = evaluate_adversarial_coverage(adv_results)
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
