"""Testes consumidores, de integração e dos 3 ajustes da auditoria estática para LedgerV0616."""

from __future__ import annotations

import ast
import inspect
import json
import math
import os
from pathlib import Path
from unittest import mock

import pytest
from arkhe_runtime.ledger_v0616.contracts import (
    APPROVAL_OP_SCHEMA,
    BRANCH_B_RESUMABLE_APPROVAL_PHASES,
    AnchorAuthorityServiceProtocol,
    AuthorityTrustStoreProtocol,
    FaultInjectedError,
    LedgerV0616Protocol,
    PrincipalSignerProtocol,
)


def _build_signers_and_trust_store():
    from arkhe_runtime.ledger_v0616 import AuthorityTrustStore, PrincipalSigner

    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-01", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-01", "recovery_approver"),
        "observer": PrincipalSigner.generate("sensor-observer-01", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-01", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-01", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-01", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-01", "operator"),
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


def test_arkhe_runtime_ledger_v0616_consumer_e2e_lifecycle(tmp_path: Path) -> None:
    """Teste consumidor/integração ponta a ponta: falha imediatamente sem a implementação."""
    from arkhe_runtime.ledger_v0616 import (
        AnchorAuthorityService,
        LedgerV0616,
        quarantine_and_recover_segment,
        register_new_ledger,
        write_append_fsync,
    )

    signers, ts = _build_signers_and_trust_store()
    assert isinstance(signers["anchor"], PrincipalSignerProtocol)
    assert isinstance(ts, AuthorityTrustStoreProtocol)

    root = str(tmp_path)
    anchor_path = os.path.join(root, "anchor_registry.json")
    anc = AnchorAuthorityService(
        anchor_path, ts, authority_signer=signers["anchor"], allowed_root=root
    )
    assert isinstance(anc, AnchorAuthorityServiceProtocol)
    anc.initialize_empty_registry()

    orig_path = os.path.join(root, "primary.jsonl")
    register_new_ledger(orig_path, anc, ledger_id="led-consumer-primary")
    ledger = LedgerV0616(orig_path, anc)
    assert isinstance(ledger, LedgerV0616Protocol)

    ledger.transition("c1", "H-CONSUMER", "CREATE", "INIT", signer=signers["orchestrator"])
    ledger.register_evidence("ev-1", "H-CONSUMER", "SUPPORT", "obs-1", signer=signers["observer"])
    write_append_fsync(orig_path, b'{"corrupted_tail')

    quar_path = os.path.join(root, "primary.quarantine.jsonl")
    rec_path = os.path.join(root, "recovered.jsonl")
    manifest = quarantine_and_recover_segment(
        orig_path, quar_path, rec_path, anc, recovered_ledger_id="led-consumer-rec"
    )
    assert manifest["valid_events_recovered"] == 2
    assert manifest["tail_integrity_failed"] is True

    rec_ledger = LedgerV0616(rec_path, anc)
    res = rec_ledger.resume_from_recovery(signers["approver"], True)
    assert res["status"] == "RECOVERY_APPROVED"

    rec_ledger.adjudicate_evidence(
        "adj-1", "ev-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    rec_ledger.issue_m4_receipt("rc-1", "H-CONSUMER", signer=signers["m4_gate"])
    rec_ledger.transition(
        "res-1", "H-CONSUMER", "RESOLVE", "DONE", signer=signers["m4_gate"], receipt_id="rc-1"
    )

    audit = rec_ledger.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["anchor_status"] == "APPROVED"
    assert audit["event_count"] == 5


@pytest.mark.parametrize("bad_value", [math.nan, math.inf, -math.inf])
def test_canonical_json_rejects_nan_and_infinity(bad_value: float) -> None:
    """Ajuste 1 da auditoria estática: canonical_json deve rejeitar NaN/Infinity com allow_nan=False."""
    from arkhe_runtime.ledger_v0616 import canonical_json

    with pytest.raises(ValueError):
        canonical_json({"metric": bad_value})


def test_resume_from_recovery_branch_b_accepts_journal_recorded_with_published_approval(
    tmp_path: Path,
) -> None:
    """Ajuste 2 da auditoria estática: Ramo B aceita JOURNAL_RECORDED quando .recovery_approved.json já foi gravado."""
    from arkhe_runtime.ledger_v0616 import (
        AnchorAuthorityService,
        LedgerV0616,
        approval_op_journal_path,
        approval_record_path,
        quarantine_and_recover_segment,
        register_new_ledger,
        write_append_fsync,
    )
    from arkhe_runtime.ledger_v0616 import ledger_v0616 as ledger_mod

    assert {"JOURNAL_RECORDED", "APPROVAL_PUBLISHED"} == BRANCH_B_RESUMABLE_APPROVAL_PHASES

    signers, ts = _build_signers_and_trust_store()
    root = str(tmp_path)
    anc = AnchorAuthorityService(
        os.path.join(root, "anchor_registry.json"),
        ts,
        authority_signer=signers["anchor"],
        allowed_root=root,
    )
    anc.initialize_empty_registry()

    src_path = os.path.join(root, "crash_between_publish_and_journal.jsonl")
    register_new_ledger(src_path, anc)
    LedgerV0616(src_path, anc).transition(
        "c1", "H-BRB", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"broken')

    rec_path = src_path + ".rec"
    quarantine_and_recover_segment(src_path, src_path + ".q", rec_path, anc)

    ap_op_p = approval_op_journal_path(rec_path)
    ap_p = approval_record_path(rec_path)
    real_replace = ledger_mod.write_atomic_replace

    def fail_on_approval_published_journal(target_path: str, data: bytes) -> None:
        if target_path == ap_op_p and b'"APPROVAL_PUBLISHED"' in data:
            raise FaultInjectedError("CRASH_BETWEEN_AP_PUBLISH_AND_JOURNAL_UPDATE")
        real_replace(target_path, data)

    with mock.patch.object(
        ledger_mod, "write_atomic_replace", side_effect=fail_on_approval_published_journal
    ):
        with pytest.raises(FaultInjectedError, match="CRASH_BETWEEN_AP_PUBLISH_AND_JOURNAL_UPDATE"):
            LedgerV0616(rec_path, anc).resume_from_recovery(signers["approver"], True)

    # Estado em disco após o crash: sidecar de aprovação existe, mas o journal ainda está em JOURNAL_RECORDED.
    assert os.path.isfile(ap_p)
    with open(ap_op_p, encoding="utf-8") as jf:
        jdoc = json.load(jf)
    assert jdoc["schema"] == APPROVAL_OP_SCHEMA
    assert jdoc["phase"] == "JOURNAL_RECORDED"

    # Retomada com nova instância deve concluir sem erro!
    resumed = LedgerV0616(rec_path, anc)
    res = resumed.resume_from_recovery(signers["approver"], True)
    assert res["status"] == "RECOVERY_APPROVED"
    resumed.transition("c2", "H-BRB-2", "CREATE", "POST_RECOVERY", signer=signers["orchestrator"])
    audit = resumed.verify_ledger_integrity()
    assert audit["verified"] is True
    assert audit["event_count"] == 2


def test_quarantine_and_recover_segment_has_no_redundant_if_true_ast() -> None:
    """Ajuste 3 da auditoria estática: remover wrapper redundante `if True:` em quarantine_and_recover_segment."""
    from arkhe_runtime.ledger_v0616 import quarantine_and_recover_segment

    src = inspect.getsource(quarantine_and_recover_segment)
    tree = ast.parse(src)
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.If)
            and isinstance(node.test, ast.Constant)
            and node.test.value is True
        ):
            pytest.fail(
                "Wrapper redundante `if True:` ainda presente em quarantine_and_recover_segment"
            )
