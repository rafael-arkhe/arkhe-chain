#!/usr/bin/env python3
"""Suíte adversarial v0.6.17 Fase 1 (H-173..H-184) + Matriz de Injeção de Falhas.

Valida os contratos `FaultInjectionOutcome` e `NCA001GateReport` em
`arkhe_runtime.ledger_v0616.contracts`, exercita todos os 12 cenários
adversariais `H-173..H-184` e executa a matriz de injeção de falhas em todas
as fronteiras de persistência do `LedgerV0616` (`Recovery(f) ∈ {CONSISTENT, FAIL_CLOSED}`),
mantendo explicitamente `G7=FAIL` enquanto `NCA-001` permanece `NOT_PREREGISTERED`.
"""

from __future__ import annotations

import copy
import dataclasses
import os
from pathlib import Path
from typing import Any
from unittest import mock

import pytest
from arkhe_runtime.ledger_v0616 import (
    crypto_and_locks_v0616 as cl_mod,
)
from arkhe_runtime.ledger_v0616 import (
    domain_semantics_v0616 as ds_mod,
)
from arkhe_runtime.ledger_v0616 import (
    ledger_v0616 as ledger_mod,
)
from arkhe_runtime.ledger_v0616.contracts import (
    ANCHOR_SIGN_DOMAIN,
    APPROVAL_OP_SCHEMA,
    EVENT_ALLOWED_KEYS_BY_KIND,
    EVENT_SIGN_DOMAIN,
    FAULT_RECOVERY_OUTCOMES,
    NCA001_GATE_IDS,
    NCA001_GATE_REPORT_SCHEMA,
    POLICY_VERSION,
    AdjudicationError,
    FaultInjectedError,
    FaultInjectionOutcome,
    IntegrityError,
    NCA001GateReport,
)
from arkhe_runtime.ledger_v0616.crypto_and_locks_v0616 import (
    AuthorityTrustStore,
    KernelFileLock,
    PrincipalSigner,
    canonical_bytes,
    canonical_json,
    sha256_json,
    strict_json_loads,
    write_append_fsync,
    write_atomic_exclusive_link,
    write_atomic_replace,
)
from arkhe_runtime.ledger_v0616.domain_semantics_v0616 import (
    ProjectionV0616,
    apply_event_semantic,
    replay_v0616,
    sign_and_finalize_event,
)
from arkhe_runtime.ledger_v0616.ledger_v0616 import (
    AnchorAuthorityService,
    LedgerV0616,
    activate_reserved_ledger,
    approval_op_journal_path,
    approval_record_path,
    manifest_sidecar_path,
    pending_marker_path,
    quarantine_and_recover_segment,
    recovery_op_journal_path,
    register_new_ledger,
    reserve_new_ledger,
    tx_intent_journal_path,
)


def _make_pki() -> tuple[dict[str, PrincipalSigner], AuthorityTrustStore]:
    """Cria pares Ed25519 distintos por papel e um AuthorityTrustStore local."""
    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-01", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-01", "recovery_approver"),
        "approver_revoked": PrincipalSigner.generate("human-approver-revoked", "recovery_approver"),
        "observer": PrincipalSigner.generate("sensor-observer-01", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-01", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-01", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-01", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-01", "operator"),
        "rogue": PrincipalSigner.generate("untrusted-rogue-01", "recovery_approver"),
    }
    ts = AuthorityTrustStore()
    for name, signer in signers.items():
        if name == "rogue":
            continue
        ts.register_principal(
            principal_id=signer.principal_id,
            public_key_hex=signer.public_key_hex(),
            roles=[signer.role],
            active=(name != "approver_revoked"),
        )
    return signers, ts


def _make_anchor(
    root: str,
    signers: dict[str, PrincipalSigner],
    ts: AuthorityTrustStore,
    filename: str = "anchor_registry.json",
) -> tuple[str, AnchorAuthorityService]:
    anc_path = os.path.join(root, filename)
    anc = AnchorAuthorityService(
        anc_path,
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anc.initialize_empty_registry()
    return anc_path, anc


def _create_corrupted_pending_ledger(
    root: str,
    prefix: str,
    anc: AnchorAuthorityService,
    signers: dict[str, PrincipalSigner],
) -> tuple[str, str, str]:
    """Cria um ledger com 1 evento válido + cauda corrompida e executa recuperação em PENDING."""
    src_p = os.path.join(root, f"{prefix}.jsonl")
    register_new_ledger(src_p, anc, ledger_id=f"led-{prefix}-src")
    LedgerV0616(src_p, anc).transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(src_p, b'{"corrupted_crash_tail')
    quar_p = os.path.join(root, f"{prefix}.quar.jsonl")
    rec_p = os.path.join(root, f"{prefix}.rec.jsonl")
    quarantine_and_recover_segment(
        src_p, quar_p, rec_p, anc, recovered_ledger_id=f"led-{prefix}-rec"
    )
    return src_p, quar_p, rec_p


# ---------------------------------------------------------------------------
# Contratos da Fase 1: FaultInjectionOutcome & NCA001GateReport
# ---------------------------------------------------------------------------


def test_fault_injection_outcome_and_nca001_gate_report_contracts() -> None:
    """Valida invariantes fail-closed, imutabilidade e serialização dos contratos v0.6.17."""
    consistent = FaultInjectionOutcome(
        boundary="tx.AFTER_TX_INTENT",
        operation="_run_tx",
        fault_point="AFTER_TX_INTENT",
        fault_injected=True,
        mid_state_fail_closed=True,
        recovery_status="CONSISTENT",
        recovered_event_count=1,
        detail="rollback limpo",
    )
    assert consistent.is_safe_outcome() is True
    assert consistent.to_dict()["recovery_status"] == "CONSISTENT"

    with pytest.raises(dataclasses.FrozenInstanceError):
        consistent.recovery_status = "FAIL_CLOSED"  # type: ignore[misc]

    # Status de recuperação fora de {CONSISTENT, FAIL_CLOSED} falha fechado
    with pytest.raises(IntegrityError, match="INVALID_FAULT_RECOVERY_STATUS"):
        FaultInjectionOutcome(
            boundary="tx.BAD",
            operation="_run_tx",
            fault_point="BAD",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="PARTIAL_SILENT_DRIFT",  # type: ignore[arg-type]
        )

    # Campos vazios ou contagem negativa falham fechado
    with pytest.raises(IntegrityError, match="INVALID_FAULT_OUTCOME_FIELD"):
        FaultInjectionOutcome(
            boundary="",
            operation="_run_tx",
            fault_point="AFTER_TX_INTENT",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="CONSISTENT",
        )
    with pytest.raises(IntegrityError, match="INVALID_RECOVERED_EVENT_COUNT"):
        FaultInjectionOutcome(
            boundary="tx.NEG",
            operation="_run_tx",
            fault_point="AFTER_TX_INTENT",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="CONSISTENT",
            recovered_event_count=-1,
        )

    # NCA001GateReport: G7=PASS sem PREREGISTERED falha fechado
    gates_forged = {g: "PASS" for g in sorted(NCA001_GATE_IDS)}
    with pytest.raises(IntegrityError, match="NCA001_G7_CANNOT_PASS_WITHOUT_PREREGISTRATION"):
        NCA001GateReport(
            gates=gates_forged,
            nca001_preregistration_status="NOT_PREREGISTERED",
            h173_h184_passed=12,
            h173_h184_total=12,
            fault_matrix_outcomes=(consistent,),
        )

    # Conjunto de gates incompleto ou extra falha fechado
    with pytest.raises(IntegrityError, match="INVALID_NCA001_GATE_KEYS"):
        NCA001GateReport(gates={"G1": "PASS", "G7": "FAIL"})

    with pytest.raises(IntegrityError, match="INVALID_NCA001_GATE_VERDICT"):
        bad_verdict = {g: "FAIL" for g in sorted(NCA001_GATE_IDS)}
        bad_verdict["G2"] = "MAYBE"
        NCA001GateReport(gates=bad_verdict)

    # Relatório válido com G7=FAIL e NOT_PREREGISTERED
    phase1_gates = {
        "G1": "PASS",
        "G2": "PASS",
        "G3": "PASS",
        "G4": "PASS",
        "G5": "PASS",
        "G6": "PASS",
        "G7": "FAIL",
        "G8": "FAIL",
    }
    report = NCA001GateReport(
        gates=phase1_gates,
        nca001_preregistration_status="NOT_PREREGISTERED",
        h173_h184_passed=12,
        h173_h184_total=12,
        fault_matrix_outcomes=(consistent,),
    )
    assert report.schema == NCA001_GATE_REPORT_SCHEMA
    assert report.g7_status == "FAIL"
    assert report.passed_gates == 6
    assert report.total_gates == 8
    assert report.all_gates_passed is False
    assert report.release_ready is False
    serialized = report.to_dict()
    assert serialized["g7_status"] == "FAIL"
    assert serialized["release_ready"] is False
    assert serialized["fault_matrix_count"] == 1


# ---------------------------------------------------------------------------
# Bateria Adversarial H-173..H-184 (12 casos independentes)
# ---------------------------------------------------------------------------


def test_h173_cross_ledger_approval_replay_and_digest_substitution_blocked(
    tmp_path: Path,
) -> None:
    """H-173: replay de `.recovery_approved.json` entre ledgers distintos e substituição de digest falham fechado."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    _, _, rec_a = _create_corrupted_pending_ledger(root, "h173_a", anc, signers)
    _, _, rec_b = _create_corrupted_pending_ledger(root, "h173_b", anc, signers)

    led_a = LedgerV0616(rec_a, anc)
    led_a.resume_from_recovery(signers["approver"], True)
    valid_approval_a_bytes = Path(approval_record_path(rec_a)).read_bytes()

    # 1. Plantar sidecar de aprovação de Ledger A em Ledger B (ainda PENDING) sem journal -> falha fechado
    write_atomic_replace(approval_record_path(rec_b), valid_approval_a_bytes)
    led_b = LedgerV0616(rec_b, anc)
    with pytest.raises(IntegrityError, match="PENDING_ORPHAN_APPROVAL_SIDECAR_WITHOUT_JOURNAL"):
        led_b.resume_from_recovery(signers["approver"], True)

    # 2. Mesmo fabricando `.approval_op.json` apontando para o approval de A, o manifesto de B diverge!
    ap_a = strict_json_loads(valid_approval_a_bytes)
    mf_b = strict_json_loads(Path(manifest_sidecar_path(rec_b)).read_bytes())
    mf_b_digest = sha256_json(mf_b)
    write_atomic_replace(
        approval_op_journal_path(rec_b),
        canonical_bytes(
            {
                "schema": APPROVAL_OP_SCHEMA,
                "manifest_sha256": mf_b_digest,
                "approval_digest": ap_a["approval_digest"],
                "phase": "APPROVAL_PUBLISHED",
            }
        ),
    )
    with pytest.raises(IntegrityError, match="APPROVAL_LINEAGE_MISMATCH"):
        led_b.resume_from_recovery(signers["approver"], True)

    # 3. Adulterar campo de linhagem ou substituir approval_digest no sidecar já aprovado falha fechado
    tampered_lineage = copy.deepcopy(ap_a)
    tampered_lineage["source_ledger_id"] = "led-forged-src"
    write_atomic_replace(approval_record_path(rec_a), canonical_bytes(tampered_lineage))
    with pytest.raises(IntegrityError, match="APPROVAL_LINEAGE_MISMATCH"):
        led_a.verify_writable_state()

    tampered_digest = copy.deepcopy(ap_a)
    tampered_digest["approval_digest"] = "0" * 64
    write_atomic_replace(approval_record_path(rec_a), canonical_bytes(tampered_digest))
    with pytest.raises(IntegrityError, match="APPROVAL_DIGEST_MISMATCH"):
        led_a.verify_writable_state()


def test_h174_trust_store_digest_drift_and_post_revocation_audit_fail_closed(
    tmp_path: Path,
) -> None:
    """H-174: deriva no trust_store_digest invalida âncora e revogação de principal bloqueia novas escritas."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    anc_path, anc = _make_anchor(root, signers, ts)

    led_p = os.path.join(root, "h174.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-h174")
    led = LedgerV0616(led_p, anc)
    led.transition("c1", "H-174", "CREATE", "INIT", signer=signers["orchestrator"])
    assert led.verify_writable_state()["verified"] is True

    # 1. Mutar o trust store (registrar novo principal) gera deriva em trust_store_digest -> âncora falha fechado
    extra = PrincipalSigner.generate("extra-observer-99", "observer")
    ts_drifted = AuthorityTrustStore(ts.to_dict()["principals"])
    ts_drifted.register_principal(extra.principal_id, extra.public_key_hex(), [extra.role], True)
    anc_drifted = AnchorAuthorityService(
        anc_path, ts_drifted, authority_signer=signers["anchor"], allowed_root=root
    )
    with pytest.raises(IntegrityError, match="ANCHOR_TRUST_STORE_DIGEST_MISMATCH"):
        anc_drifted.load_verified_unlocked()

    # 2. Revogar o orquestrador no trust store e re-inicializar âncora com novo trust store bloqueia escritas
    ts_revoked = AuthorityTrustStore(ts.to_dict()["principals"])
    ts_revoked.revoke_principal(signers["orchestrator"].principal_id)
    anc_rev_path = os.path.join(root, "anchor_revoked.json")
    anc_rev = AnchorAuthorityService(
        anc_rev_path, ts_revoked, authority_signer=signers["anchor"], allowed_root=root
    )
    anc_rev.initialize_empty_registry()
    led_rev_p = os.path.join(root, "h174_rev.jsonl")
    register_new_ledger(led_rev_p, anc_rev, ledger_id="led-h174-rev")
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        LedgerV0616(led_rev_p, anc_rev).transition(
            "c-rev", "H-174-REV", "CREATE", "INIT", signer=signers["orchestrator"]
        )


def test_h175_anchor_registry_domain_separation_and_authority_role_enforced(
    tmp_path: Path,
) -> None:
    """H-175: separação de domínio Ed25519 na âncora e papel estrito `anchor_authority` são enforçados."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    anc_path, anc = _make_anchor(root, signers, ts)

    doc = anc.load_verified_unlocked()
    orig_bytes = Path(anc_path).read_bytes()

    # 1. Assinar o mesmo payload da âncora com EVENT_SIGN_DOMAIN (confusão de domínio) -> rejeitado
    payload = {k: v for k, v in doc.items() if k != "authority_signature_ed25519"}
    wrong_domain_sig = signers["anchor"].sign_obj(EVENT_SIGN_DOMAIN, payload)
    forged_domain_doc = {**payload, "authority_signature_ed25519": wrong_domain_sig}
    write_atomic_replace(anc_path, canonical_bytes(forged_domain_doc))
    with pytest.raises(IntegrityError, match="ED25519_SIGNATURE_INVALID"):
        anc.load_verified_unlocked()

    # 2. Assinar o registro de âncora usando um papel não autorizado (orchestrator) -> rejeitado
    wrong_role_payload = copy.deepcopy(payload)
    wrong_role_payload["authority_principal_id"] = signers["orchestrator"].principal_id
    wrong_role_payload["authority_role"] = signers["orchestrator"].role
    wrong_role_sig = signers["orchestrator"].sign_obj(ANCHOR_SIGN_DOMAIN, wrong_role_payload)
    wrong_role_doc = {**wrong_role_payload, "authority_signature_ed25519": wrong_role_sig}
    write_atomic_replace(anc_path, canonical_bytes(wrong_role_doc))
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        anc.load_verified_unlocked()

    # Restaura e confirma consistência
    write_atomic_replace(anc_path, orig_bytes)
    assert anc.load_verified_unlocked()["registry_epoch"] == doc["registry_epoch"]


def test_h176_event_chain_fork_reorder_and_duplicate_event_id_blocked(tmp_path: Path) -> None:
    """H-176: reordenação de eventos, duplicação de event_id e enxerto entre ledgers falham fechado."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    led_a_p = os.path.join(root, "h176_a.jsonl")
    led_b_p = os.path.join(root, "h176_b.jsonl")
    register_new_ledger(led_a_p, anc, ledger_id="led-h176-a")
    register_new_ledger(led_b_p, anc, ledger_id="led-h176-b")

    led_a = LedgerV0616(led_a_p, anc)
    led_a.transition("ev-1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    led_a.transition("ev-2", "H2", "CREATE", "INIT", signer=signers["orchestrator"])

    # 1. Duplicação de event_id já existente no ledger falha fechado
    with pytest.raises(IntegrityError, match="DUPLICATE_EVENT_ID"):
        led_a.transition("ev-1", "H3", "CREATE", "INIT", signer=signers["orchestrator"])

    # 2. Reordenação dos dois eventos em disco quebra cadeia previous_event_digest no replay
    lines = Path(led_a_p).read_bytes().splitlines(keepends=True)
    reordered_p = os.path.join(root, "h176_reordered.jsonl")
    write_atomic_replace(reordered_p, lines[1] + lines[0])
    with pytest.raises(IntegrityError, match="PREVIOUS_EVENT_DIGEST_MISMATCH"):
        replay_v0616(reordered_p, ts)

    # 3. Enxerto de evento assinado de Ledger A no Ledger B (sem atualizar âncora) falha fechado
    write_append_fsync(led_b_p, lines[0])
    with pytest.raises(IntegrityError, match="UNAUTHORIZED_EXTERNAL_LEDGER_MUTATION_OR_ROLLBACK"):
        LedgerV0616(led_b_p, anc).verify_writable_state()


def test_h177_fsync_error_and_divergent_tx_intent_reconciliation_fail_closed(
    tmp_path: Path,
) -> None:
    """H-177: erro de fsync no append, estado divergente e `.tx_intent.json` corrompido falham fechado."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    led_p = os.path.join(root, "h177.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-h177")
    led = LedgerV0616(led_p, anc)

    # 1. Falha de fsync durante append mantém `.tx_intent.json` (fail-closed) e reconcilia de forma consistente
    with pytest.raises(FaultInjectedError, match="INJECTED_APPEND_FSYNC_ERROR"):
        led.transition(
            "c1",
            "H-177",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="DURING_APPEND_FSYNC_ERROR",
        )
    with pytest.raises(IntegrityError, match="UNCOMMITTED_TX_INTENT"):
        led.verify_writable_state()
    rec = led.reconcile_in_flight_tx()
    assert rec["status"] == "COMMITTED_APPENDED_INTENT"
    assert led.verify_writable_state()["event_count"] == 1

    # 2. Estado divergente em `.tx_intent.json` (nem prev_* nem new_* batem com disco) -> falha fechado
    with pytest.raises(FaultInjectedError):
        led.transition(
            "c2",
            "H-177-2",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="AFTER_TX_INTENT",
        )
    tx_p = tx_intent_journal_path(led_p)
    intent_doc = strict_json_loads(Path(tx_p).read_bytes())
    intent_doc["prev_file_sha256"] = "0" * 64
    intent_doc["new_file_sha256"] = "f" * 64
    write_atomic_replace(tx_p, canonical_bytes(intent_doc))
    with pytest.raises(IntegrityError, match="TX_DIVERGENT_STATE_REQUIRES_QUARANTINE_RECOVERY"):
        led.reconcile_in_flight_tx()

    # 3. `.tx_intent.json` com schema inválido falha fechado
    write_atomic_replace(tx_p, canonical_bytes({"schema": "bogus-schema"}))
    with pytest.raises(IntegrityError, match="CORRUPT_TX_INTENT_JOURNAL"):
        led.reconcile_in_flight_tx()


def test_h178_forensic_lineage_quarantine_and_original_tampering_blocked(tmp_path: Path) -> None:
    """H-178: adulteração da quarentena, do arquivo original (REQUIRED) ou do manifesto bloqueia aprovação."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    src_p, quar_p, rec_p = _create_corrupted_pending_ledger(root, "h178", anc, signers)
    led_rec = LedgerV0616(rec_p, anc)
    saved_quar = Path(quar_p).read_bytes()
    saved_src = Path(src_p).read_bytes()
    mf_p = manifest_sidecar_path(rec_p)
    saved_mf = Path(mf_p).read_bytes()

    # 1. Adulterar 1 byte da quarentena bloqueia resume_from_recovery
    write_atomic_replace(quar_p, saved_quar + b"X")
    with pytest.raises(IntegrityError, match="QUARANTINE_FILE_SHA256_MISMATCH"):
        led_rec.resume_from_recovery(signers["approver"], True)
    write_atomic_replace(quar_p, saved_quar)

    # 2. Adulterar arquivo original sob retenção REQUIRED bloqueia aprovação
    write_atomic_replace(src_p, saved_src + b"Y")
    with pytest.raises(IntegrityError, match="ORIGINAL_FILE_SHA256_MISMATCH"):
        led_rec.resume_from_recovery(signers["approver"], True)

    # 3. Deletar arquivo original sob retenção REQUIRED bloqueia aprovação
    os.unlink(src_p)
    with pytest.raises(IntegrityError, match="ORIGINAL_FILE_MISSING_REQUIRED"):
        led_rec.resume_from_recovery(signers["approver"], True)
    write_atomic_replace(src_p, saved_src)

    # 4. Adulterar `.recovery_manifest.json` quebra vínculo manifest_sha256 na âncora
    mf_tampered = strict_json_loads(saved_mf)
    mf_tampered["stop_reason"] = "tampered-reason"
    write_atomic_replace(mf_p, canonical_bytes(mf_tampered))
    with pytest.raises(IntegrityError, match="ANCHOR_MANIFEST_BINDING_MISMATCH"):
        led_rec.resume_from_recovery(signers["approver"], True)
    write_atomic_replace(mf_p, saved_mf)

    # Restauração integral permite aprovação limpa
    led_rec.resume_from_recovery(signers["approver"], True)
    assert led_rec.verify_writable_state()["verified"] is True


def test_h179_recovery_op_journal_conflict_and_preexisting_artifact_blocked(tmp_path: Path) -> None:
    """H-179: artefato pré-existente não rastreado, conflito de `.recovery_op.json` e aprovação prematura falham fechado."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    # 1. Artefato pré-existente sem journal bloqueia nova recuperação
    src1 = os.path.join(root, "h179_pre.jsonl")
    register_new_ledger(src1, anc, ledger_id="led-h179-1")
    LedgerV0616(src1, anc).transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    write_append_fsync(src1, b'{"cut')
    quar1 = os.path.join(root, "h179_pre.quar.jsonl")
    rec1 = os.path.join(root, "h179_pre.rec.jsonl")
    write_atomic_replace(quar1, b"stray-untracked-file")
    with pytest.raises(IntegrityError, match="PREEXISTING_UNTRACKED_RECOVERY_ARTIFACT"):
        quarantine_and_recover_segment(src1, quar1, rec1, anc)
    os.unlink(quar1)

    # 2. Recuperação interrompida em AFTER_STARTED bloqueia aprovação prematura
    with pytest.raises(FaultInjectedError):
        quarantine_and_recover_segment(src1, quar1, rec1, anc, fault_at="AFTER_STARTED")
    with pytest.raises(IntegrityError, match="CANNOT_APPROVE_INCOMPLETE_RECOVERY_OP"):
        LedgerV0616(rec1, anc).resume_from_recovery(signers["approver"], True)

    # 3. Retomar com `quarantine_path` diferente do registrado no journal falha fechado
    with pytest.raises(IntegrityError, match="CONFLICTING_RECOVERY_OPERATION_IN_PROGRESS"):
        quarantine_and_recover_segment(src1, quar1 + ".other", rec1, anc)

    # 4. Retomar com parâmetros originais conclui e remove journal
    mf = quarantine_and_recover_segment(src1, quar1, rec1, anc)
    assert mf["valid_events_recovered"] == 1
    assert not os.path.exists(recovery_op_journal_path(rec1))


def test_h180_role_escalation_and_unauthorized_m4_resolution_blocked(tmp_path: Path) -> None:
    """H-180: escalonamento de papel e RESOLVE com recibo M4 reprovado ou de outra hipótese falham fechado."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    led_p = os.path.join(root, "h180.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-h180")
    led = LedgerV0616(led_p, anc)
    led.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    led.transition("c2", "H2", "CREATE", "INIT", signer=signers["orchestrator"])

    # 1. Observer não pode transicionar hipótese; orchestrator não pode emitir recibo M4
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        led.transition("c-esc", "H3", "CREATE", "INIT", signer=signers["observer"])
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        led.issue_m4_receipt("rc-esc", "H1", signer=signers["orchestrator"])

    # 2. Evidência CONTRADICT aceita mantém M4 all_pass=False e bloqueia RESOLVE
    led.register_evidence("e-con", "H1", "CONTRADICT", "counterexample", signer=signers["observer"])
    led.adjudicate_evidence(
        "adj-con", "e-con", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    rc_fail = led.issue_m4_receipt("rc-h1-fail", "H1", signer=signers["m4_gate"])
    assert rc_fail["all_pass"] is False
    with pytest.raises(IntegrityError, match="INVALID_OR_STALE_RECEIPT"):
        led.transition(
            "res-fail",
            "H1",
            "RESOLVE",
            "DONE",
            signer=signers["m4_gate"],
            receipt_id="rc-h1-fail",
        )

    # 3. Recibo M4 aprovado de H2 não pode resolver H1 (isolamento por hipótese)
    led.register_evidence("e-h2", "H2", "SUPPORT", "valid-h2", signer=signers["observer"])
    led.adjudicate_evidence(
        "adj-h2", "e-h2", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    rc_h2 = led.issue_m4_receipt("rc-h2-pass", "H2", signer=signers["m4_gate"])
    assert rc_h2["all_pass"] is True
    with pytest.raises(IntegrityError, match="EVIDENCE_HYPOTHESIS_BINDING_VIOLATION"):
        led.transition(
            "res-cross",
            "H1",
            "RESOLVE",
            "DONE",
            signer=signers["m4_gate"],
            receipt_id="rc-h2-pass",
        )


def test_h181_read_only_vs_writable_separation_and_sidecar_tampering_fail_closed(
    tmp_path: Path,
) -> None:
    """H-181 (P1-06): separação read-only vs writable nos 6 estados e detecção de sidecar adulterado em read-only."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    # RESERVED -> read_only OK (writable=False), writable falha fechado
    p_res = os.path.join(root, "h181_res.jsonl")
    reserve_new_ledger(p_res, anc, ledger_id="led-h181-res")
    l_res = LedgerV0616(p_res, anc)
    ro = l_res.verify_integrity_read_only()
    assert ro["verified"] is True and ro["anchor_status"] == "RESERVED" and ro["writable"] is False
    with pytest.raises(IntegrityError, match="ANCHOR_RESERVED_NOT_INITIALIZED"):
        l_res.verify_writable_state()

    # REGISTERED_CLEAN -> ambos OK
    activate_reserved_ledger(p_res, anc)
    l_res.transition("c1", "H-181", "CREATE", "INIT", signer=signers["orchestrator"])
    assert l_res.verify_integrity_read_only()["writable"] is True
    assert l_res.verify_writable_state()["writable"] is True

    # PENDING + QUARANTINED_SUPERSEDED -> read_only OK, writable falha fechado
    src_p, _, rec_p = _create_corrupted_pending_ledger(root, "h181_pd", anc, signers)
    l_src = LedgerV0616(src_p, anc)
    l_rec = LedgerV0616(rec_p, anc)
    assert l_src.verify_integrity_read_only()["anchor_status"] == "QUARANTINED_SUPERSEDED"
    assert l_src.verify_integrity_read_only()["writable"] is False
    with pytest.raises(IntegrityError, match="LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE"):
        l_src.verify_writable_state()

    assert l_rec.verify_integrity_read_only()["anchor_status"] == "PENDING"
    assert l_rec.verify_integrity_read_only()["writable"] is False
    with pytest.raises(IntegrityError, match="ANCHOR_PENDING_NOT_WRITABLE"):
        l_rec.verify_writable_state()

    # Adulteração do marcador `.pending_recovery` faz até `verify_integrity_read_only()` falhar fechado
    mk_p = pending_marker_path(rec_p)
    saved_mk = Path(mk_p).read_bytes()
    Path(mk_p).write_bytes(b"f" * 64)
    with pytest.raises(IntegrityError, match="MARKER_MANIFEST_HASH_MISMATCH"):
        l_rec.verify_integrity_read_only()
    Path(mk_p).write_bytes(saved_mk)

    # APPROVED -> ambos OK
    l_rec.resume_from_recovery(signers["approver"], True)
    assert l_rec.verify_integrity_read_only()["anchor_status"] == "APPROVED"
    assert l_rec.verify_writable_state()["writable"] is True


def test_h182_strict_json_closed_event_schema_symlink_and_nfs_fail_closed(tmp_path: Path) -> None:
    """H-182 (F0.1): strict_json_loads, conjunto fechado em todos os 8 event_kinds, anti-symlink e anti-NFS."""
    signers, ts = _make_pki()

    # 1. Chaves duplicadas e constantes não-JSON
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        strict_json_loads('{"a": {"x": 1, "x": 2}}')
    for token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(IntegrityError, match="NON_JSON_CONSTANT_REJECTED"):
            strict_json_loads(f'{{"v": {token}}}')

    # 2. Chaves extras rejeitadas em TODOS os 8 event_kinds conhecidos
    assert set(EVENT_ALLOWED_KEYS_BY_KIND.keys()) == set(ds_mod.KNOWN_EVENT_KINDS)
    sample_cores: dict[str, tuple[dict[str, Any], PrincipalSigner]] = {
        "EVIDENCE_REGISTERED": (
            {
                "event_id": "x-1",
                "event_kind": "EVIDENCE_REGISTERED",
                "evidence_id": "e1",
                "hypothesis_id": "H1",
                "evidence_record": {},
                "state_digest": "a" * 64,
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["observer"],
        ),
        "EVIDENCE_ADJUDICATED": (
            {
                "event_id": "x-2",
                "event_kind": "EVIDENCE_ADJUDICATED",
                "evidence_id": "e1",
                "hypothesis_id": "H1",
                "previous_state_digest": "a" * 64,
                "qualification_status": "QUALIFIED",
                "adjudication_status": "ACCEPTED",
                "superseded_by_evidence_id": None,
                "new_state_digest": "b" * 64,
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["adjudicator"],
        ),
        "M4_RECEIPT_RECORDED": (
            {
                "event_id": "x-3",
                "event_kind": "M4_RECEIPT_RECORDED",
                "receipt_id": "r1",
                "hypothesis_id": "H1",
                "receipt": {},
                "receipt_digest": "a" * 64,
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["m4_gate"],
        ),
        "HYPOTHESIS_TRANSITION": (
            {
                "event_id": "x-4",
                "event_kind": "HYPOTHESIS_TRANSITION",
                "hypothesis_id": "H1",
                "episode_id": "H1-ep1",
                "from_state_version": 0,
                "to_state_version": 1,
                "to_state_digest": "a" * 64,
                "state_version_record": {},
                "transition_type": "CREATE",
                "reason_code": "INIT",
                "receipt_id": None,
                "receipt_digest": None,
                "evidence_ids": [],
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["orchestrator"],
        ),
        "DEPENDENCY_REGISTERED": (
            {
                "event_id": "x-5",
                "event_kind": "DEPENDENCY_REGISTERED",
                "depends_on": "H1",
                "dependent": "H2",
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["operator"],
        ),
        "DEPENDENCY_CLOSED": (
            {
                "event_id": "x-6",
                "event_kind": "DEPENDENCY_CLOSED",
                "depends_on": "H1",
                "dependent": "H2",
                "reason_code": "DONE",
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["operator"],
        ),
        "MANDATORY_INVESTIGATION_OPENED": (
            {
                "event_id": "x-7",
                "event_kind": "MANDATORY_INVESTIGATION_OPENED",
                "investigation_id": "INV-1",
                "hypothesis_id": "H1",
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["operator"],
        ),
        "MANDATORY_INVESTIGATION_CLOSED": (
            {
                "event_id": "x-8",
                "event_kind": "MANDATORY_INVESTIGATION_CLOSED",
                "investigation_id": "INV-1",
                "hypothesis_id": "H1",
                "reason_code": "RESOLVED",
                "policy_version": POLICY_VERSION,
                "forged_extra": 1,
            },
            signers["adjudicator"],
        ),
    }
    assert set(sample_cores.keys()) == set(ds_mod.KNOWN_EVENT_KINDS)
    for core, signer in sample_cores.values():
        signed = sign_and_finalize_event(core, "GENESIS", signer)
        with pytest.raises(IntegrityError, match="UNEXPECTED_EVENT_KEYS"):
            apply_event_semantic(ProjectionV0616(), signed, "GENESIS", ts)

    # 3. Anti-symlink e anti-NFS fail-closed
    real_f = tmp_path / "real.bin"
    real_f.write_bytes(b"ok")
    sym_f = tmp_path / "link.bin"
    os.symlink(str(real_f), str(sym_f))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_atomic_exclusive_link(str(sym_f), b"nope")
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_atomic_replace(str(sym_f), b"nope")

    with mock.patch.object(cl_mod, "_detect_filesystem_type", return_value="nfs4"):
        with pytest.raises(IntegrityError, match="NFS_UNSUPPORTED_FAIL_CLOSED"):
            with KernelFileLock(str(tmp_path / "nfs.lock"), timeout_sec=0.05):
                pass


def test_h183_identifier_injection_path_traversal_and_invalid_utf8_blocked(
    tmp_path: Path,
) -> None:
    """H-183: traversal fora de allowed_root, identificadores maliciosos e UTF-8 inválido falham fechado."""
    signers, ts = _make_pki()
    sub_root = tmp_path / "jailed_root"
    sub_root.mkdir()
    _, anc = _make_anchor(str(sub_root), signers, ts)

    # 1. Path traversal escapando de allowed_root
    escaped_path = os.path.join(str(sub_root), "..", "escaped.jsonl")
    with pytest.raises(IntegrityError, match="PATH_OUTSIDE_ALLOWED_ROOT"):
        register_new_ledger(escaped_path, anc, ledger_id="led-escape")

    # 2. Identificadores maliciosos (espaços, barras, NUL, vazio, >128 chars)
    led_p = os.path.join(str(sub_root), "h183.jsonl")
    register_new_ledger(led_p, anc, ledger_id="led-h183")
    led = LedgerV0616(led_p, anc)
    for bad_id in ("", "../evil", "H 1", "H\x001", "A" * 129):
        with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
            led.transition("c-bad", bad_id, "CREATE", "INIT", signer=signers["orchestrator"])

    # 3. Bytes UTF-8 inválidos falham fechado em strict_json_loads e durante replay
    with pytest.raises(IntegrityError, match="INVALID_JSON_UTF8"):
        strict_json_loads(b"\xff\xfe\xfd")
    bad_utf8 = sub_root / "bad_utf8.jsonl"
    bad_utf8.write_bytes(b"\xff\xfe\xfd\n")
    with pytest.raises((IntegrityError, UnicodeDecodeError)):
        replay_v0616(str(bad_utf8), ts)


def test_h184_chained_multi_generation_recovery_and_nca001_g7_fail_closed(
    tmp_path: Path,
) -> None:
    """H-184: recuperação encadeada em múltiplas gerações (Gen0->Gen1->Gen2) + gate NCA-001 G7=FAIL."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    _, anc = _make_anchor(root, signers, ts)

    # Geração 0 -> corrupção -> Geração 1 aprovada -> novo evento -> corrupção -> Geração 2 aprovada
    gen0 = os.path.join(root, "gen0.jsonl")
    register_new_ledger(gen0, anc, ledger_id="led-gen0")
    LedgerV0616(gen0, anc).transition(
        "c0", "H-CHAIN", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(gen0, b'{"gen0_crash')

    gen1 = os.path.join(root, "gen1.jsonl")
    quarantine_and_recover_segment(
        gen0, os.path.join(root, "gen0.quar.jsonl"), gen1, anc, recovered_ledger_id="led-gen1"
    )
    l_gen1 = LedgerV0616(gen1, anc)
    l_gen1.resume_from_recovery(signers["approver"], True)
    l_gen1.register_evidence(
        "ev-gen1", "H-CHAIN", "SUPPORT", "obs-gen1", signer=signers["observer"]
    )
    write_append_fsync(gen1, b'{"gen1_crash')

    gen2 = os.path.join(root, "gen2.jsonl")
    mf2 = quarantine_and_recover_segment(
        gen1, os.path.join(root, "gen1.quar.jsonl"), gen2, anc, recovered_ledger_id="led-gen2"
    )
    assert mf2["valid_events_recovered"] == 2
    l_gen2 = LedgerV0616(gen2, anc)
    l_gen2.resume_from_recovery(signers["approver"], True)
    l_gen2.adjudicate_evidence(
        "adj-gen2", "ev-gen1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )

    audit_gen2 = l_gen2.verify_writable_state()
    assert audit_gen2["verified"] is True
    assert audit_gen2["anchor_status"] == "APPROVED"
    assert audit_gen2["event_count"] == 3

    # Ambas as gerações anteriores permanecem permanentemente QUARANTINED_SUPERSEDED (não graváveis)
    for old_p in (gen0, gen1):
        old_led = LedgerV0616(old_p, anc)
        assert old_led.verify_integrity_read_only()["anchor_status"] == "QUARANTINED_SUPERSEDED"
        with pytest.raises(IntegrityError, match="LEDGER_QUARANTINED_SUPERSEDED_NOT_WRITABLE"):
            old_led.verify_writable_state()

    # Contrato NCA-001 G7=FAIL mantido até PR dedicado de integração NCA-001
    report = NCA001GateReport(
        gates={
            "G1": "PASS",
            "G2": "PASS",
            "G3": "PASS",
            "G4": "PASS",
            "G5": "PASS",
            "G6": "PASS",
            "G7": "FAIL",
            "G8": "FAIL",
        },
        nca001_preregistration_status="NOT_PREREGISTERED",
        h173_h184_passed=12,
        h173_h184_total=12,
    )
    assert report.g7_status == "FAIL"
    assert report.release_ready is False


# ---------------------------------------------------------------------------
# Matriz Completa de Injeção de Falhas em Todas as Fronteiras de Persistência
# ---------------------------------------------------------------------------


def test_fault_injection_matrix_all_persistence_boundaries_consistent_or_fail_closed(
    tmp_path: Path,
) -> None:
    """Exercita todas as fronteiras de persistência do LedgerV0616 e garante Recovery(f) ∈ {CONSISTENT, FAIL_CLOSED}."""
    signers, ts = _make_pki()
    root = str(tmp_path)
    anc_path, anc = _make_anchor(root, signers, ts)
    outcomes: list[FaultInjectionOutcome] = []

    # -----------------------------------------------------------------------
    # 1. Fronteiras de Inicialização (RESERVED -> REGISTERED_CLEAN)
    # -----------------------------------------------------------------------
    init_p1 = os.path.join(root, "matrix_init_reserved.jsonl")
    reserve_new_ledger(init_p1, anc, ledger_id="led-m-init-1")
    l_init1 = LedgerV0616(init_p1, anc)
    with pytest.raises(IntegrityError, match="ANCHOR_RESERVED_NOT_INITIALIZED"):
        l_init1.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    activate_reserved_ledger(init_p1, anc)
    l_init1.transition("c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"])
    assert l_init1.verify_writable_state()["event_count"] == 1
    outcomes.append(
        FaultInjectionOutcome(
            boundary="init.AFTER_RESERVE_BEFORE_ACTIVATE",
            operation="register_new_ledger",
            fault_point="AFTER_RESERVE_BEFORE_ACTIVATE",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="CONSISTENT",
            recovered_event_count=1,
            detail="RESERVED bloqueia escritas e ativa de forma idempotente",
        )
    )

    init_p2 = os.path.join(root, "matrix_init_activate_fail.jsonl")
    reserve_new_ledger(init_p2, anc, ledger_id="led-m-init-2")
    with mock.patch.object(
        ledger_mod,
        "write_atomic_exclusive_link",
        side_effect=FaultInjectedError("CRASH_ACTIVATE_LINK"),
    ):
        with pytest.raises(FaultInjectedError, match="CRASH_ACTIVATE_LINK"):
            activate_reserved_ledger(init_p2, anc)
    l_init2 = LedgerV0616(init_p2, anc)
    with pytest.raises(IntegrityError, match="ANCHOR_RESERVED_NOT_INITIALIZED"):
        l_init2.verify_writable_state()
    activate_reserved_ledger(init_p2, anc)
    assert l_init2.verify_writable_state()["event_count"] == 0
    outcomes.append(
        FaultInjectionOutcome(
            boundary="init.DURING_ACTIVATE_EXCLUSIVE_LINK",
            operation="activate_reserved_ledger",
            fault_point="DURING_ACTIVATE_EXCLUSIVE_LINK",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="CONSISTENT",
            recovered_event_count=0,
            detail="Falha no link exclusivo preserva RESERVED e retomada conclui",
        )
    )

    # -----------------------------------------------------------------------
    # 2. Fronteiras de Recuperação (todas as 6 fases de quarantine_and_recover_segment)
    # -----------------------------------------------------------------------
    recovery_fault_points = (
        "AFTER_STARTED",
        "AFTER_QUARANTINE_PUBLISHED",
        "AFTER_RECOVERED_PUBLISHED",
        "AFTER_MANIFEST_PUBLISHED",
        "AFTER_PENDING_PUBLISHED",
        "AFTER_ANCHOR_COMMITTED",
    )
    for idx, fp in enumerate(recovery_fault_points):
        src_p = os.path.join(root, f"matrix_rec_{idx}.jsonl")
        register_new_ledger(src_p, anc, ledger_id=f"led-m-rec-{idx}")
        LedgerV0616(src_p, anc).transition(
            "c1", "H1", "CREATE", "INIT", signer=signers["orchestrator"]
        )
        write_append_fsync(src_p, b'{"broken_tail')
        q_p, r_p = src_p + ".quar", src_p + ".rec"

        with pytest.raises(FaultInjectedError):
            quarantine_and_recover_segment(src_p, q_p, r_p, anc, fault_at=fp)
        with pytest.raises(IntegrityError):
            LedgerV0616(r_p, anc).verify_writable_state()

        mf = quarantine_and_recover_segment(src_p, q_p, r_p, anc)
        assert mf["valid_events_recovered"] == 1
        assert not os.path.exists(recovery_op_journal_path(r_p))
        outcomes.append(
            FaultInjectionOutcome(
                boundary=f"recovery.{fp}",
                operation="quarantine_and_recover_segment",
                fault_point=fp,
                fault_injected=True,
                mid_state_fail_closed=True,
                recovery_status="CONSISTENT",
                recovered_event_count=mf["valid_events_recovered"],
                detail="Retomada idempotente concluiu e removeu journal",
            )
        )

    # -----------------------------------------------------------------------
    # 3. Fronteiras de Aprovação (4 fases + Ramo B de resume_from_recovery)
    # -----------------------------------------------------------------------
    approval_fault_points = (
        "AFTER_APPROVAL_JOURNAL",
        "AFTER_APPROVAL_PUBLISHED",
        "AFTER_ANCHOR_APPROVED",
        "AFTER_MARKER_REMOVED",
    )
    for idx, fp in enumerate(approval_fault_points):
        _, _, rec_p = _create_corrupted_pending_ledger(root, f"matrix_ap_{idx}", anc, signers)
        with pytest.raises(FaultInjectedError):
            LedgerV0616(rec_p, anc).resume_from_recovery(signers["approver"], True, fault_at=fp)
        with pytest.raises(IntegrityError):
            LedgerV0616(rec_p, anc).verify_writable_state()

        resumed = LedgerV0616(rec_p, anc)
        resumed.resume_from_recovery(signers["approver"], True)
        audit = resumed.verify_writable_state()
        assert audit["verified"] is True and audit["event_count"] == 1
        outcomes.append(
            FaultInjectionOutcome(
                boundary=f"approval.{fp}",
                operation="resume_from_recovery",
                fault_point=fp,
                fault_injected=True,
                mid_state_fail_closed=True,
                recovery_status="CONSISTENT",
                recovered_event_count=audit["event_count"],
                detail="Nova instância retomou aprovação para APPROVED",
            )
        )

    # Ramo B: crash entre publish de `.recovery_approved.json` e update do journal
    _, _, brb_rec = _create_corrupted_pending_ledger(root, "matrix_ap_brb", anc, signers)
    ap_op_p = approval_op_journal_path(brb_rec)
    real_replace = ledger_mod.write_atomic_replace

    def _crash_on_ap_published_journal(target: str, data: bytes) -> None:
        if target == ap_op_p and b'"APPROVAL_PUBLISHED"' in data:
            raise FaultInjectedError("CRASH_BRANCH_B_JOURNAL_UPDATE")
        real_replace(target, data)

    with mock.patch.object(
        ledger_mod, "write_atomic_replace", side_effect=_crash_on_ap_published_journal
    ):
        with pytest.raises(FaultInjectedError, match="CRASH_BRANCH_B_JOURNAL_UPDATE"):
            LedgerV0616(brb_rec, anc).resume_from_recovery(signers["approver"], True)
    with pytest.raises(IntegrityError):
        LedgerV0616(brb_rec, anc).verify_writable_state()
    LedgerV0616(brb_rec, anc).resume_from_recovery(signers["approver"], True)
    brb_audit = LedgerV0616(brb_rec, anc).verify_writable_state()
    assert brb_audit["verified"] is True and brb_audit["event_count"] == 1
    outcomes.append(
        FaultInjectionOutcome(
            boundary="approval.BETWEEN_PUBLISH_AND_JOURNAL_UPDATE",
            operation="resume_from_recovery",
            fault_point="BETWEEN_PUBLISH_AND_JOURNAL_UPDATE",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="CONSISTENT",
            recovered_event_count=brb_audit["event_count"],
            detail="Ramo B retomou JOURNAL_RECORDED com sidecar já publicado",
        )
    )

    # -----------------------------------------------------------------------
    # 4. Fronteiras de Transação (_run_tx: todas as 5 fases)
    # -----------------------------------------------------------------------
    tx_p = os.path.join(root, "matrix_tx.jsonl")
    register_new_ledger(tx_p, anc, ledger_id="led-m-tx")
    l_tx = LedgerV0616(tx_p, anc)

    tx_consistent_cases = [
        ("AFTER_TX_INTENT", "c-t1", "H-T1", "ROLLED_BACK_UNAPPENDED_INTENT", 0),
        ("DURING_APPEND_FSYNC_ERROR", "c-t2", "H-T2", "COMMITTED_APPENDED_INTENT", 1),
        ("AFTER_EVENT_APPENDED", "c-t3", "H-T3", "COMMITTED_APPENDED_INTENT", 2),
        ("AFTER_ANCHOR_HEAD_UPDATED", "c-t4", "H-T4", "COMMITTED_APPENDED_INTENT", 3),
    ]
    for fp, ev_id, hyp_id, expected_rec_status, expected_count in tx_consistent_cases:
        with pytest.raises(FaultInjectedError):
            l_tx.transition(
                ev_id, hyp_id, "CREATE", "INIT", signer=signers["orchestrator"], fault_at=fp
            )
        with pytest.raises(IntegrityError, match="UNCOMMITTED_TX_INTENT"):
            l_tx.verify_writable_state()
        rec_res = l_tx.reconcile_in_flight_tx()
        assert rec_res["status"] == expected_rec_status
        audit = l_tx.verify_writable_state()
        assert audit["event_count"] == expected_count
        outcomes.append(
            FaultInjectionOutcome(
                boundary=f"tx.{fp}",
                operation="_run_tx",
                fault_point=fp,
                fault_injected=True,
                mid_state_fail_closed=True,
                recovery_status="CONSISTENT",
                recovered_event_count=expected_count,
                detail=f"reconcile_in_flight_tx -> {expected_rec_status}",
            )
        )

    # DURING_APPEND_PARTIAL_WRITE -> FAIL_CLOSED em reconcile_in_flight_tx (exige quarentena)
    with pytest.raises(FaultInjectedError, match="INJECTED_PARTIAL_APPEND_WRITE"):
        l_tx.transition(
            "c-t5",
            "H-T5",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="DURING_APPEND_PARTIAL_WRITE",
        )
    with pytest.raises(IntegrityError, match="UNCOMMITTED_TX_INTENT"):
        l_tx.verify_writable_state()
    with pytest.raises(IntegrityError, match="TX_CORRUPT_TAIL_REQUIRES_QUARANTINE_RECOVERY"):
        l_tx.reconcile_in_flight_tx()
    outcomes.append(
        FaultInjectionOutcome(
            boundary="tx.DURING_APPEND_PARTIAL_WRITE",
            operation="_run_tx",
            fault_point="DURING_APPEND_PARTIAL_WRITE",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="FAIL_CLOSED",
            recovered_event_count=None,
            detail="Cauda truncada falha fechado exigindo quarantine_and_recover_segment",
        )
    )

    # -----------------------------------------------------------------------
    # 5. Fronteira de Persistência da Âncora + Journal de TX Corrompido
    # -----------------------------------------------------------------------
    anc_tx_p = os.path.join(root, "matrix_anchor_crash.jsonl")
    register_new_ledger(anc_tx_p, anc, ledger_id="led-m-anc-crash")
    l_anc_tx = LedgerV0616(anc_tx_p, anc)

    def _crash_on_anchor_replace(target: str, data: bytes) -> None:
        if os.path.abspath(target) == os.path.abspath(anc_path):
            raise FaultInjectedError("CRASH_ANCHOR_ATOMIC_REPLACE")
        real_replace(target, data)

    with mock.patch.object(
        ledger_mod, "write_atomic_replace", side_effect=_crash_on_anchor_replace
    ):
        with pytest.raises(FaultInjectedError, match="CRASH_ANCHOR_ATOMIC_REPLACE"):
            l_anc_tx.transition("c-anc", "H-ANC", "CREATE", "INIT", signer=signers["orchestrator"])
    with pytest.raises(IntegrityError, match="UNCOMMITTED_TX_INTENT"):
        l_anc_tx.verify_writable_state()
    anc_rec = l_anc_tx.reconcile_in_flight_tx()
    assert anc_rec["status"] == "COMMITTED_APPENDED_INTENT"
    assert l_anc_tx.verify_writable_state()["event_count"] == 1
    outcomes.append(
        FaultInjectionOutcome(
            boundary="anchor.WRITE_ATOMIC_REPLACE_DURING_TX",
            operation="commit_head_advance",
            fault_point="WRITE_ATOMIC_REPLACE_DURING_TX",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="CONSISTENT",
            recovered_event_count=1,
            detail="Âncora intacta em disco e reconciliação avança cabeça com segurança",
        )
    )

    # Journal `.tx_intent.json` corrompido -> FAIL_CLOSED
    corrupt_tx_p = os.path.join(root, "matrix_corrupt_intent.jsonl")
    register_new_ledger(corrupt_tx_p, anc, ledger_id="led-m-corrupt-tx")
    l_corrupt_tx = LedgerV0616(corrupt_tx_p, anc)
    with pytest.raises(FaultInjectedError):
        l_corrupt_tx.transition(
            "c-cor",
            "H-COR",
            "CREATE",
            "INIT",
            signer=signers["orchestrator"],
            fault_at="AFTER_TX_INTENT",
        )
    write_atomic_replace(tx_intent_journal_path(corrupt_tx_p), b'{"schema":"corrupted"}')
    with pytest.raises(IntegrityError, match="UNCOMMITTED_TX_INTENT"):
        l_corrupt_tx.verify_writable_state()
    with pytest.raises(IntegrityError, match="CORRUPT_TX_INTENT_JOURNAL"):
        l_corrupt_tx.reconcile_in_flight_tx()
    outcomes.append(
        FaultInjectionOutcome(
            boundary="tx.CORRUPT_TX_INTENT_JOURNAL",
            operation="reconcile_in_flight_tx",
            fault_point="CORRUPT_TX_INTENT_JOURNAL",
            fault_injected=True,
            mid_state_fail_closed=True,
            recovery_status="FAIL_CLOSED",
            recovered_event_count=None,
            detail="Journal de intenção corrompido recusa reconciliação (fail-closed)",
        )
    )

    # Verificação final da matriz e emissão do NCA001GateReport com G7=FAIL
    assert len(outcomes) == 20
    assert all(o.is_safe_outcome() for o in outcomes)
    assert all(o.recovery_status in FAULT_RECOVERY_OUTCOMES for o in outcomes)
    assert any(o.recovery_status == "CONSISTENT" for o in outcomes)
    assert any(o.recovery_status == "FAIL_CLOSED" for o in outcomes)

    gate_report = NCA001GateReport(
        gates={
            "G1": "PASS",
            "G2": "PASS",
            "G3": "PASS",
            "G4": "PASS",
            "G5": "PASS",
            "G6": "PASS",
            "G7": "FAIL",
            "G8": "FAIL",
        },
        nca001_preregistration_status="NOT_PREREGISTERED",
        h173_h184_passed=12,
        h173_h184_total=12,
        fault_matrix_outcomes=tuple(outcomes),
    )
    assert gate_report.g7_status == "FAIL"
    assert gate_report.release_ready is False
    assert len(gate_report.fault_matrix_outcomes) == 20
    # Garante serialização JSON estrita sem NaN/Infinity
    assert strict_json_loads(canonical_json(gate_report.to_dict()))["g7_status"] == "FAIL"
