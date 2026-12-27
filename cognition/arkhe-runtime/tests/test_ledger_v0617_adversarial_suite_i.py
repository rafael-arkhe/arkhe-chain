#!/usr/bin/env python3
"""Suíte adversarial experimental real do Checklist I (`T-001..T-115`) sobre `LedgerV0616`.

Exercita em disco real e sem `unittest.mock` os 12 cenários críticos prioritários do
Checklist I (`T-010`, `T-023`, `T-024`, `T-030`, `T-031`, `T-050`, `T-063`, `T-072`,
`T-073`, `T-092`, `T-095`, `T-114`) e 8 cenários complementares de fronteira
(`T-001`, `T-005`, `T-018`, `T-035`, `T-054`, `T-068`, `T-080`, `T-105`), totalizando
`20/115` casos reais em `TESTED_PASS` e mantendo explicitamente os `95/115` restantes
em `NOT_STARTED`.
"""

from __future__ import annotations

import ast
import copy
import inspect
import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from arkhe_runtime.ledger_v0616 import adversarial_catalog as catalog_mod
from arkhe_runtime.ledger_v0616.adversarial_catalog import (
    ADVERSARIAL_CATALOG,
    ADVERSARIAL_CATALOG_IDS,
    ADVERSARIAL_CATALOG_TOTAL_CASES,
    COMPLEMENTARY_BOUNDARY_IDS,
    PRIORITY_SUITE_I_IDS,
    SUITE_I_IMPLEMENTED_IDS,
    AdversarialCoverageReport,
    AdversarialExecutionResult,
    AdversarialTestCase,
    AdversarialTestState,
    build_adversarial_catalog,
    evaluate_adversarial_coverage,
    get_adversarial_test_case,
)
from arkhe_runtime.ledger_v0616.contracts import (
    ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH,
    DEFAULT_MAX_JSON_BYTES,
    DEFAULT_MAX_JSON_DEPTH,
    H173_H184_CHECK_IDS,
    JSON_DOS_LIMIT_EXCEEDED,
    MAX_EVENTS_PER_SEGMENT,
    NCA001_GATE_IDS,
    NCA_001_CONTROLLED_PROFILE,
    NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED,
    POLICY_VERSION,
    PRINCIPAL_ALREADY_REGISTERED,
    PRINCIPAL_REVOKED_REUSE_FORBIDDEN,
    SEGMENT_EVENT_LIMIT_EXCEEDED,
    SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR,
    WITNESS_REQUIRED_FOR_NCA001_CONTROLLED,
    AdjudicationError,
    EpistemicPromotionStatus,
    FaultRecoveryStatus,
    IntegrityError,
    NCA001GateStatus,
    NCA001SignedGateReport,
    V0617ManifestFailureReason,
    classify_quarantined_superseded_variant_v0617,
    validate_approval_op_v0617,
    validate_recovery_op_v0617,
    validate_tx_intent_v0617,
)
from arkhe_runtime.ledger_v0616.crypto_and_locks_v0616 import (
    TRUST_STORE_SEALED_ERROR,
    AuthorityTrustStore,
    KernelFileLock,
    PrincipalSigner,
    TrustStoreMutationError,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    sha256_json,
    strict_json_loads,
    write_append_fsync,
    write_atomic_replace,
)
from arkhe_runtime.ledger_v0616.domain_semantics_v0616 import (
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    sign_and_finalize_event,
)
from arkhe_runtime.ledger_v0616.ledger_v0616 import (
    AnchorAuthorityService,
    LedgerV0616,
    quarantine_and_recover_segment,
    register_new_ledger,
)
from arkhe_runtime.ledger_v0616.nca001_adapter import (
    NCA001LedgerAdapter,
    evaluate_platform_lock_matrix,
    sign_platform_attestation,
    verify_platform_attestation,
    verify_v0617_sha256_manifest,
    write_v0617_sha256_manifest,
)


class _DiskMonotonicWitness:
    """Testemunha monotônica determinística persistida em disco real (sem mock)."""

    def __init__(self, state_path: str) -> None:
        self.state_path = os.path.abspath(state_path)
        self.lock_path = self.state_path + ".lock"
        os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
        if not os.path.exists(self.state_path):
            write_atomic_replace(self.state_path, canonical_bytes({"min_epoch": 0}))

    def read_min_epoch(self) -> int:
        with KernelFileLock(self.lock_path, timeout_sec=5.0):
            with open(self.state_path, encoding="utf-8") as fh:
                doc = strict_json_loads(fh.read())
            return int(doc["min_epoch"])

    def advance_epoch(self, new_epoch: int, registry_digest: str) -> None:
        with KernelFileLock(self.lock_path, timeout_sec=5.0):
            current = self.read_min_epoch_unlocked()
            if new_epoch < current:
                raise IntegrityError(f"WITNESS_NON_MONOTONIC ({new_epoch} < {current})")
            write_atomic_replace(
                self.state_path,
                canonical_bytes({"min_epoch": new_epoch, "registry_digest": registry_digest}),
            )

    def read_min_epoch_unlocked(self) -> int:
        with open(self.state_path, encoding="utf-8") as fh:
            doc = strict_json_loads(fh.read())
        return int(doc["min_epoch"])


def _make_real_pki() -> tuple[dict[str, PrincipalSigner], AuthorityTrustStore]:
    """Cria signatários Ed25519 reais por papel e trust store somente com chaves públicas."""
    signers = {
        "anchor": PrincipalSigner.generate("authority-anchor-suite-i", "anchor_authority"),
        "approver": PrincipalSigner.generate("human-approver-suite-i", "recovery_approver"),
        "approver_revoked": PrincipalSigner.generate(
            "human-approver-revoked-suite-i", "recovery_approver"
        ),
        "observer": PrincipalSigner.generate("sensor-observer-suite-i", "observer"),
        "adjudicator": PrincipalSigner.generate("board-adjudicator-suite-i", "adjudicator"),
        "m4_gate": PrincipalSigner.generate("gate-m4-suite-i", "m4_gate"),
        "orchestrator": PrincipalSigner.generate("core-orchestrator-suite-i", "orchestrator"),
        "operator": PrincipalSigner.generate("ops-operator-suite-i", "operator"),
        "rogue": PrincipalSigner.generate("untrusted-rogue-suite-i", "recovery_approver"),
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
    root: Path,
    signers: dict[str, PrincipalSigner],
    ts: AuthorityTrustStore,
    *,
    witness: _DiskMonotonicWitness | None = None,
    deployment_profile: str = ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    filename: str = "anchor_registry.json",
) -> tuple[str, AnchorAuthorityService]:
    anc_path = str(root / filename)
    anc = AnchorAuthorityService(
        anc_path,
        ts,
        authority_signer=signers["anchor"],
        allowed_root=str(root),
        monotonic_witness=witness,
        deployment_profile=deployment_profile,
    )
    anc.initialize_empty_registry()
    return anc_path, anc


def _pass_result(test_id: str, evidence: dict[str, Any], detail: str) -> AdversarialExecutionResult:
    return AdversarialExecutionResult(
        test_id=test_id,
        state=AdversarialTestState.TESTED_PASS,
        executed_real=True,
        used_mocks=False,
        evidence_sha256=sha256_json({"test_id": test_id, "evidence": evidence}),
        detail=detail,
    )


# ---------------------------------------------------------------------------
# 12 Cenários Prioritários do Checklist I (T-010..T-114)
# ---------------------------------------------------------------------------


def _run_t010(work: Path) -> AdversarialExecutionResult:
    """T-010: Bloqueio de reativação/sobrescrita de principal revogado e mutação pós-selagem."""
    signers, ts = _make_real_pki()
    with pytest.raises(TrustStoreMutationError, match=PRINCIPAL_REVOKED_REUSE_FORBIDDEN):
        ts.register_principal(
            principal_id=signers["approver_revoked"].principal_id,
            public_key_hex=signers["approver_revoked"].public_key_hex(),
            roles=["recovery_approver"],
            active=True,
        )
    with pytest.raises(TrustStoreMutationError, match=PRINCIPAL_ALREADY_REGISTERED):
        ts.register_principal(
            principal_id=signers["observer"].principal_id,
            public_key_hex=signers["observer"].public_key_hex(),
            roles=["observer"],
            active=True,
        )
    ts.seal()
    new_signer = PrincipalSigner.generate("late-observer-t010", "observer")
    with pytest.raises(TrustStoreMutationError, match=TRUST_STORE_SEALED_ERROR):
        ts.register_principal(
            principal_id=new_signer.principal_id,
            public_key_hex=new_signer.public_key_hex(),
            roles=["observer"],
            active=True,
        )
    return _pass_result(
        "T-010",
        {"sealed": ts.is_sealed, "revoked_blocked": True, "overwrite_blocked": True},
        "AuthorityTrustStore bloqueou reativação, sobrescrita e mutação pós-selagem.",
    )


def _run_t023(work: Path) -> AdversarialExecutionResult:
    """T-023: Rejeição fail-closed de chaves JSON duplicadas e constantes NaN/Infinity."""
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        strict_json_loads('{"a": 1, "a": 2}')
    for token in ("NaN", "Infinity", "-Infinity"):
        with pytest.raises(IntegrityError, match="NON_JSON_CONSTANT_REJECTED"):
            strict_json_loads(f'{{"v": {token}}}')
    return _pass_result(
        "T-023",
        {"duplicate_rejected": True, "constants_rejected": ["NaN", "Infinity", "-Infinity"]},
        "strict_json_loads rejeitou chaves duplicadas e NaN/Infinity.",
    )


def _run_t024(work: Path) -> AdversarialExecutionResult:
    """T-024: Rejeição fail-closed de excesso de profundidade e tamanho máximo JSON anti-DoS."""
    deep_payload = "[" * (DEFAULT_MAX_JSON_DEPTH + 1) + "0" + "]" * (DEFAULT_MAX_JSON_DEPTH + 1)
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(deep_payload)
    oversized_payload = b'"' + (b"x" * (DEFAULT_MAX_JSON_BYTES + 16)) + b'"'
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(oversized_payload)
    return _pass_result(
        "T-024",
        {
            "max_depth_enforced": DEFAULT_MAX_JSON_DEPTH,
            "max_bytes_enforced": DEFAULT_MAX_JSON_BYTES,
        },
        "Limites anti-DoS de profundidade e bytes aplicados em strict_json_loads.",
    )


def _run_t030(work: Path) -> AdversarialExecutionResult:
    """T-030: Rejeição fail-closed de chave extra fora do schema fechado e policy_version adulterada."""
    signers, ts = _make_real_pki()
    proj = ProjectionV0616()
    ev_core = {
        "event_id": "ev-t030-extra",
        "event_kind": "MANDATORY_INVESTIGATION_OPENED",
        "policy_version": POLICY_VERSION,
        "investigation_id": "inv-t030",
        "hypothesis_id": "H-T030",
        "unexpected_extra_key": "forged",
    }
    signed_extra = sign_and_finalize_event(ev_core, "GENESIS", signers["operator"])
    with pytest.raises(IntegrityError):
        apply_event_semantic(proj, signed_extra, "GENESIS", ts)

    ev_bad_policy = {
        "event_id": "ev-t030-policy",
        "event_kind": "MANDATORY_INVESTIGATION_OPENED",
        "policy_version": "ocrh-policy-forged-v9.9.9",
        "investigation_id": "inv-t030-2",
        "hypothesis_id": "H-T030",
    }
    signed_bad_policy = sign_and_finalize_event(ev_bad_policy, "GENESIS", signers["operator"])
    with pytest.raises(IntegrityError, match="POLICY_VERSION_MISMATCH"):
        apply_event_semantic(proj, signed_bad_policy, "GENESIS", ts)
    return _pass_result(
        "T-030",
        {"extra_key_rejected": True, "policy_mismatch_rejected": True},
        "Schema fechado de eventos e policy_version enforçados fail-closed.",
    )


def _run_t031(work: Path) -> AdversarialExecutionResult:
    """T-031: Rejeição fail-closed de symlink em destino ou ancestral e fuga de allowed_root."""
    allowed_dir = work / "allowed_t031"
    outside_dir = work / "outside_t031"
    allowed_dir.mkdir(parents=True, exist_ok=True)
    outside_dir.mkdir(parents=True, exist_ok=True)
    outside_file = outside_dir / "escape.jsonl"
    outside_file.write_text("", encoding="utf-8")

    sym_file = allowed_dir / "link_target.jsonl"
    os.symlink(str(outside_file), str(sym_file))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        assert_safe_path_no_symlinks(str(sym_file), allowed_root=str(allowed_dir))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_atomic_replace(str(sym_file), b"blocked")
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_append_fsync(str(sym_file), b"blocked\n")
    with pytest.raises(IntegrityError, match="PATH_OUTSIDE_ALLOWED_ROOT"):
        assert_safe_path_no_symlinks(str(outside_file), allowed_root=str(allowed_dir))
    return _pass_result(
        "T-031",
        {"symlink_rejected": True, "outside_root_rejected": True},
        "Symlinks e fuga de allowed_root bloqueados em validação e escrita.",
    )


def _run_t050(work: Path) -> AdversarialExecutionResult:
    """T-050: Bloqueio fail-closed de M4 com CONTRADICT ativo, digest adulterado ou papel indevido."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t050.json")
    led_path = str(work / "ledger_t050.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t050")
    led = LedgerV0616(led_path, anc)

    led.transition("ev-t050-c", "H-T050", "CREATE", "INIT", signer=signers["orchestrator"])
    led.register_evidence(
        "evid-t050-sup",
        "H-T050",
        "SUPPORT",
        "evidencia-suporte-real",
        signer=signers["observer"],
        event_id="ev-t050-reg-sup",
    )
    led.adjudicate_evidence(
        "ev-t050-adj-sup",
        "evid-t050-sup",
        "QUALIFIED",
        "ACCEPTED",
        signer=signers["adjudicator"],
    )
    led.register_evidence(
        "evid-t050-con",
        "H-T050",
        "CONTRADICT",
        "evidencia-contraditoria-ativa",
        signer=signers["observer"],
        event_id="ev-t050-reg-con",
    )
    led.transition(
        "ev-t050-upd", "H-T050", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"]
    )

    # CONTRADICT não descartada mantém all_pass == False
    rc = led.issue_m4_receipt("rc-t050", "H-T050", signer=signers["m4_gate"], event_id="ev-t050-rc")
    assert rc["all_pass"] is False

    # Papel não autorizado para emitir recibo M4 falha fechado
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        led.issue_m4_receipt(
            "rc-t050-bad-role",
            "H-T050",
            signer=signers["observer"],
            event_id="ev-t050-rc-bad",
        )

    # Adulteração de raw_content vs content_digest falha fechado em compute_m4_pass
    tampered_map = {
        "e1": {
            "polarity": "SUPPORT",
            "qualification_status": "QUALIFIED",
            "adjudication_status": "ACCEPTED",
            "evidence_namespace": "EMPIRICAL_UNVERIFIED",
            "content_integrity": "DIGEST_MATCH",
            "raw_content": "conteudo-adulterado",
            "content_digest": "0" * 64,
        }
    }
    with pytest.raises(AdjudicationError, match="RAW_CONTENT_DIGEST_VERIFICATION_FAILED"):
        compute_m4_pass(tampered_map, ["e1"])
    return _pass_result(
        "T-050",
        {"m4_all_pass_with_contradict": rc["all_pass"], "tampered_digest_rejected": True},
        "M4 bloqueou CONTRADICT ativo, papel indevido e digest adulterado.",
    )


def _run_t063(work: Path) -> AdversarialExecutionResult:
    """T-063: Rollback abaixo da testemunha e obrigatoriedade de testemunha em NCA_001_CONTROLLED."""
    signers, ts = _make_real_pki()
    with pytest.raises(IntegrityError, match=WITNESS_REQUIRED_FOR_NCA001_CONTROLLED):
        NCA001LedgerAdapter(
            str(work / "nca_no_witness"),
            signers,
            ts,
            monotonic_witness=None,
            deployment_profile=NCA_001_CONTROLLED_PROFILE,
        )

    witness = _DiskMonotonicWitness(str(work / "witness_t063.json"))
    anc_path, anc = _make_anchor(
        work,
        signers,
        ts,
        witness=witness,
        deployment_profile=NCA_001_CONTROLLED_PROFILE,
        filename="anchor_t063.json",
    )
    snapshot_bytes = Path(anc_path).read_bytes()

    led_path = str(work / "ledger_t063.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t063")
    LedgerV0616(led_path, anc).transition(
        "ev-t063-1", "H-T063", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    assert witness.read_min_epoch() >= 2

    # Simula rollback em disco restaurando snapshot antigo da âncora
    write_atomic_replace(anc_path, snapshot_bytes)
    with pytest.raises(IntegrityError, match="ANCHOR_ROLLBACK_DETECTED"):
        anc.load_verified_unlocked()
    return _pass_result(
        "T-063",
        {"witness_required_enforced": True, "rollback_detected": True},
        "Testemunha monotônica detectou rollback e bloqueou modo controlado sem testemunha.",
    )


def _run_t072(work: Path) -> AdversarialExecutionResult:
    """T-072: Detecção fail-closed de adulteração do anchor_registry.json e entries_digest."""
    signers, ts = _make_real_pki()
    anc_path, anc = _make_anchor(work, signers, ts, filename="anchor_t072.json")
    led_path = str(work / "ledger_t072.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t072")

    raw_doc = strict_json_loads(Path(anc_path).read_text(encoding="utf-8"))
    tampered = copy.deepcopy(raw_doc)
    tampered["entries_digest"] = "f" * 64
    write_atomic_replace(anc_path, canonical_bytes(tampered))
    with pytest.raises(IntegrityError):
        anc.load_verified_unlocked()

    tampered_sig = copy.deepcopy(raw_doc)
    tampered_sig["authority_signature_ed25519"] = "a" * 128
    write_atomic_replace(anc_path, canonical_bytes(tampered_sig))
    with pytest.raises((IntegrityError, AdjudicationError)):
        anc.load_verified_unlocked()
    return _pass_result(
        "T-072",
        {"entries_digest_tamper_rejected": True, "signature_tamper_rejected": True},
        "Adulteração de entries_digest e assinatura da âncora falhou fechado.",
    )


def _run_t073(work: Path) -> AdversarialExecutionResult:
    """T-073: Limite de eventos por segmento e rejeição de truncamento abaixo da âncora."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t073.json")
    led_path = str(work / "ledger_t073.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t073")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t073-1", "H-T073", "CREATE", "INIT", signer=signers["orchestrator"])

    # Truncar arquivo abaixo do compromisso ancorado deve falhar fechado na recuperação
    write_atomic_replace(led_path, b"")
    with pytest.raises(IntegrityError, match=SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR):
        quarantine_and_recover_segment(
            led_path,
            str(work / "ledger_t073.quar.jsonl"),
            str(work / "ledger_t073.rec.jsonl"),
            anc,
            recovered_ledger_id="led-t073-rec",
        )

    # Limite de eventos por segmento configurado em LedgerV0616
    led_cap_path = str(work / "ledger_t073_cap.jsonl")
    register_new_ledger(led_cap_path, anc, ledger_id="led-t073-cap")
    led_cap = LedgerV0616(led_cap_path, anc, max_events_per_segment=1)
    led_cap.transition("ev-t073-cap-1", "H-CAP", "CREATE", "INIT", signer=signers["orchestrator"])
    with pytest.raises(IntegrityError, match=SEGMENT_EVENT_LIMIT_EXCEEDED):
        led_cap.transition(
            "ev-t073-cap-2", "H-CAP", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"]
        )
    return _pass_result(
        "T-073",
        {
            "truncation_rejected": True,
            "segment_limit_enforced": True,
            "default_max_events_per_segment": MAX_EVENTS_PER_SEGMENT,
        },
        "Truncamento abaixo da âncora e teto de eventos por segmento bloqueados.",
    )


def _run_t092(work: Path) -> AdversarialExecutionResult:
    """T-092: Quarentena e recuperação de cauda corrompida com bloqueio de escrita enquanto PENDING."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t092.json")
    src_path = str(work / "ledger_t092.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-t092-src")
    LedgerV0616(src_path, anc).transition(
        "ev-t092-1", "H-T092", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupted_tail_without_closing_brace')

    quar_path = str(work / "ledger_t092.quar.jsonl")
    rec_path = str(work / "ledger_t092.rec.jsonl")
    rec_result = quarantine_and_recover_segment(
        src_path, quar_path, rec_path, anc, recovered_ledger_id="led-t092-rec"
    )
    assert rec_result["recovery_status"] == "RECOVERY_PENDING_ADJUDICATION"
    assert rec_result["valid_events_recovered"] == 1

    rec_led = LedgerV0616(rec_path, anc)
    with pytest.raises(IntegrityError):
        rec_led.transition(
            "ev-t092-blocked", "H-T092", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"]
        )
    return _pass_result(
        "T-092",
        {
            "recovery_status": rec_result["recovery_status"],
            "valid_events_recovered": rec_result["valid_events_recovered"],
            "pending_write_blocked": True,
        },
        "Quarentena preservou prefixo válido e bloqueou escrita enquanto PENDING.",
    )


def _run_t095(work: Path) -> AdversarialExecutionResult:
    """T-095: Rejeição de aprovação revogada/rogue e divergência de compromisso no ramo APPROVED."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t095.json")
    src_path = str(work / "ledger_t095.jsonl")
    register_new_ledger(src_path, anc, ledger_id="led-t095-src")
    LedgerV0616(src_path, anc).transition(
        "ev-t095-1", "H-T095", "CREATE", "INIT", signer=signers["orchestrator"]
    )
    write_append_fsync(src_path, b'{"corrupted_tail_t095')

    quar_path = str(work / "ledger_t095.quar.jsonl")
    rec_path = str(work / "ledger_t095.rec.jsonl")
    quarantine_and_recover_segment(
        src_path, quar_path, rec_path, anc, recovered_ledger_id="led-t095-rec"
    )
    rec_led = LedgerV0616(rec_path, anc)

    # Aprovador revogado e rogue devem falhar fechado
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        rec_led.resume_from_recovery(signers["approver_revoked"], True)
    with pytest.raises(AdjudicationError, match="UNKNOWN_PRINCIPAL"):
        rec_led.resume_from_recovery(signers["rogue"], True)

    # Falha após ANCHOR_APPROVED seguida de evento assinado não ancorado falha fechado na retomada
    with pytest.raises(RuntimeError, match="FAULT_INJECTED_AT:AFTER_ANCHOR_APPROVED"):
        rec_led.resume_from_recovery(signers["approver"], True, fault_at="AFTER_ANCHOR_APPROVED")
    last_ev = strict_json_loads(Path(rec_path).read_text(encoding="utf-8").splitlines()[-1])
    unanchored_ev = sign_and_finalize_event(
        {
            "event_id": "ev-t095-unanchored",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "policy_version": POLICY_VERSION,
            "investigation_id": "inv-t095-unanchored",
            "hypothesis_id": "H-T095",
        },
        last_ev["event_digest"],
        signers["operator"],
    )
    write_append_fsync(rec_path, canonical_bytes(unanchored_ev) + b"\n")
    with pytest.raises(IntegrityError, match=APPROVED_RESUME_CURRENT_COMMITMENT_MISMATCH):
        rec_led.resume_from_recovery(signers["approver"], True)
    return _pass_result(
        "T-095",
        {"revoked_rejected": True, "rogue_rejected": True, "approved_mismatch_rejected": True},
        "Aprovação indevida e divergência de compromisso em APPROVED bloqueadas.",
    )


def _run_t114(work: Path) -> AdversarialExecutionResult:
    """T-114: Verificação fail-closed de MANIFEST.sha256 e bloqueio epistêmico de promoção."""
    ev_dir = work / "manifest_t114"
    ev_dir.mkdir(parents=True, exist_ok=True)
    art = ev_dir / "report.json"
    art.write_text('{"ok":true}\n', encoding="utf-8")
    mf_path = write_v0617_sha256_manifest(str(ev_dir))
    verified = verify_v0617_sha256_manifest(str(ev_dir))
    assert "report.json" in verified.verified_files

    # Adulteração de conteúdo após manifesto falha fechado
    art.write_text('{"ok":false}\n', encoding="utf-8")
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.DIGEST_MISMATCH.value):
        verify_v0617_sha256_manifest(str(ev_dir))

    # Path traversal no manifesto falha fechado
    write_atomic_replace(mf_path, f"{'a' * 64}  ../escape.txt\n".encode())
    with pytest.raises(IntegrityError, match=V0617ManifestFailureReason.PATH_TRAVERSAL.value):
        verify_v0617_sha256_manifest(str(ev_dir))

    # Promoção restrita bloqueada quando qualquer gate != PASS
    partial_gates = {g: NCA001GateStatus.PASS for g in NCA001_GATE_IDS}
    partial_gates["G3"] = NCA001GateStatus.PARTIAL
    all_h = {c: True for c in H173_H184_CHECK_IDS}
    with pytest.raises(IntegrityError, match="EPISTEMIC_PROMOTION_BLOCKED"):
        NCA001SignedGateReport(
            gates=partial_gates,
            h173_h184_results=all_h,
            fault_injection_outcomes={"tx.AFTER_TX_INTENT": FaultRecoveryStatus.CONSISTENT},
            promotion_status=EpistemicPromotionStatus.HOMOLOGATED,
        )
    return _pass_result(
        "T-114",
        {
            "manifest_hash_mismatch_rejected": True,
            "manifest_traversal_rejected": True,
            "premature_promotion_blocked": True,
        },
        "MANIFEST.sha256 fail-closed e bloqueio de promoção epistêmica verificados.",
    )


# ---------------------------------------------------------------------------
# 8 Cenários Complementares de Fronteira (T-001, T-005, T-018, T-035, T-054, T-068, T-080, T-105)
# ---------------------------------------------------------------------------


def _run_t001(work: Path) -> AdversarialExecutionResult:
    """T-001: Assinatura Ed25519 forjada ou principal rogue rejeitados em evento de ledger."""
    signers, ts = _make_real_pki()
    proj = ProjectionV0616()
    ev = sign_and_finalize_event(
        {
            "event_id": "ev-t001-rogue",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "policy_version": POLICY_VERSION,
            "investigation_id": "inv-t001",
            "hypothesis_id": "H-T001",
        },
        "GENESIS",
        signers["rogue"],
    )
    with pytest.raises(AdjudicationError, match="UNKNOWN_PRINCIPAL"):
        apply_event_semantic(proj, ev, "GENESIS", ts)
    return _pass_result(
        "T-001",
        {"rogue_signature_rejected": True},
        "Assinatura de principal não registrado rejeitada fail-closed.",
    )


def _run_t005(work: Path) -> AdversarialExecutionResult:
    """T-005: Replay histórico com revogação por época (revoked_at_anchor_seq)."""
    signers, ts = _make_real_pki()
    ts.revoke_principal(signers["operator"].principal_id, revoked_at_anchor_seq=5)
    payload = {"op": "epoch-test"}
    sig = signers["operator"].sign_obj("AACA-TEST-EPOCH", payload)
    # Época anterior à revogação é aceita no replay histórico
    ts.verify_action_signature_at_epoch(
        operation="MANAGE_DEPENDENCY",
        principal_id=signers["operator"].principal_id,
        claimed_role="operator",
        domain_tag="AACA-TEST-EPOCH",
        signed_payload=payload,
        signature_hex=sig,
        anchor_seq=4,
    )
    # Época igual ou posterior falha fechado
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        ts.verify_action_signature_at_epoch(
            operation="MANAGE_DEPENDENCY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-TEST-EPOCH",
            signed_payload=payload,
            signature_hex=sig,
            anchor_seq=5,
        )
    return _pass_result(
        "T-005",
        {"historical_epoch_accepted": 4, "revoked_epoch_rejected": 5},
        "Fronteira temporal de revogação por época validada fail-closed.",
    )


def _run_t018(work: Path) -> AdversarialExecutionResult:
    """T-018: Rejeição fail-closed de UTF-8 inválido e tipo de entrada inválido em strict_json_loads."""
    with pytest.raises(IntegrityError, match="INVALID_JSON_UTF8"):
        strict_json_loads(b"\xff\xfe\xfd")
    with pytest.raises(IntegrityError, match="INVALID_JSON_INPUT_TYPE"):
        strict_json_loads(12345)  # type: ignore[arg-type]
    return _pass_result(
        "T-018",
        {"invalid_utf8_rejected": True, "invalid_type_rejected": True},
        "strict_json_loads rejeitou UTF-8 inválido e tipo não textual.",
    )


def _run_t035(work: Path) -> AdversarialExecutionResult:
    """T-035: Contenção real de KernelFileLock e bloqueio fail-closed de NFS/SMB/CIFS."""
    lock_path = str(work / "contention_t035.lock")
    with KernelFileLock(lock_path, timeout_sec=1.0):
        with pytest.raises(IntegrityError, match="LOCK_BUSY"):
            with KernelFileLock(lock_path, timeout_sec=0.05):
                pass
    for fs_name in ("nfs", "nfs4", "smb3", "cifs"):
        with pytest.raises(IntegrityError, match=NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED):
            with KernelFileLock(
                str(work / f"net_{fs_name}.lock"),
                timeout_sec=0.05,
                fs_type_detector=lambda _p, _fs=fs_name: _fs,
            ):
                pass
    return _pass_result(
        "T-035",
        {"lock_busy_verified": True, "blocked_network_fs": ["nfs", "nfs4", "smb3", "cifs"]},
        "Contenção KernelFileLock e rejeição de filesystems de rede verificadas.",
    )


def _run_t054(work: Path) -> AdversarialExecutionResult:
    """T-054: Bloqueio fail-closed de ciclo em dependências e fechamento indevido de investigação."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t054.json")
    led_path = str(work / "ledger_t054.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t054")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t054-ha", "H-A", "CREATE", "INIT", signer=signers["orchestrator"])
    led.transition("ev-t054-hb", "H-B", "CREATE", "INIT", signer=signers["orchestrator"])
    led.register_dependency("ev-t054-d1", "H-A", "H-B", signer=signers["operator"])
    with pytest.raises(IntegrityError):
        led.register_dependency("ev-t054-d2", "H-B", "H-A", signer=signers["operator"])
    led.open_mandatory_inv("ev-t054-inv-open", "inv-t054", "H-A", signer=signers["operator"])
    with pytest.raises(IntegrityError):
        led.close_mandatory_inv(
            "ev-t054-inv-bad", "inv-t054", "H-B", signer=signers["operator"], reason_code="DONE"
        )
    return _pass_result(
        "T-054",
        {"dependency_cycle_rejected": True, "investigation_mismatch_rejected": True},
        "Ciclo de dependência e fechamento de investigação divergente bloqueados.",
    )


def _run_t068(work: Path) -> AdversarialExecutionResult:
    """T-068: Modo LOCAL_DEV_ONLY emite g2_status='TESTED_FAIL' e g10_status='NOT_APPROVED'."""
    signers, ts = _make_real_pki()
    adapter = NCA001LedgerAdapter(
        str(work / "nca_local_t068"),
        signers,
        ts,
        monotonic_witness=None,
        deployment_profile=ANCHOR_DEPLOYMENT_SCOPE_LOCAL_DEV_ONLY,
    )
    verdict = adapter.evaluate_anti_rollback_gate_verdict()
    assert verdict.g2_status == "TESTED_FAIL"
    assert verdict.g10_status == "NOT_APPROVED"
    assert verdict.approved is False
    return _pass_result(
        "T-068",
        verdict.to_dict(),
        "Modo LOCAL_DEV_ONLY manteve G2=TESTED_FAIL e G10=NOT_APPROVED.",
    )


def _run_t080(work: Path) -> AdversarialExecutionResult:
    """T-080: Schemas fechados de journals e rejeição de variantes híbridas QUARANTINED_SUPERSEDED."""
    with pytest.raises(IntegrityError, match="TX_INTENT_CORRUPT_FAIL_CLOSED"):
        validate_tx_intent_v0617({"schema": "bad"})
    with pytest.raises(IntegrityError, match="RECOVERY_OP_CORRUPT_FAIL_CLOSED"):
        validate_recovery_op_v0617({"schema": "bad"})
    with pytest.raises(IntegrityError, match="APPROVAL_OP_CORRUPT_FAIL_CLOSED"):
        validate_approval_op_v0617({"schema": "bad"})
    hybrid_entry = {
        "recovery_op_id": "rec-1",
        "manifest_sha256": None,
        "snapshot_recovered_sha256": None,
        "snapshot_head_digest": None,
        "snapshot_event_count": None,
        "expected_original_path": None,
        "expected_quarantine_path": None,
        "approval_digest": None,
        "current_event_count": 1,
    }
    with pytest.raises(IntegrityError, match="HYBRID_QUARANTINED_SUPERSEDED_FIELDS"):
        classify_quarantined_superseded_variant_v0617(hybrid_entry, "led-hybrid")
    return _pass_result(
        "T-080",
        {"journals_fail_closed": True, "hybrid_quarantined_rejected": True},
        "Journals e variantes híbridas QUARANTINED_SUPERSEDED rejeitados fail-closed.",
    )


def _run_t105(work: Path) -> AdversarialExecutionResult:
    """T-105: Matriz de travas G3=PARTIAL explícito e rejeição de atestação de plataforma inválida."""
    signers, ts = _make_real_pki()
    status, matrix, _detail = evaluate_platform_lock_matrix(str(work / "lock_matrix_t105"))
    assert status is NCA001GateStatus.PARTIAL
    assert matrix["nfs_negative"] == "PASS"

    att = sign_platform_attestation(
        os_name="nt",
        platform_info="Windows-11-test",
        commit_sha="abcdef1234567",
        executed=True,
        passed=True,
        lock_probe_sha256="b" * 64,
        signer=signers["m4_gate"],
    )
    with pytest.raises(IntegrityError, match="PLATFORM_ATTESTATION_COMMIT_SHA_MISMATCH"):
        verify_platform_attestation(
            att, ts, expected_os_name="nt", expected_commit_sha="1111111222222"
        )
    with pytest.raises(IntegrityError, match="UNSIGNED_PLATFORM_ATTESTATION_REJECTED"):
        verify_platform_attestation(
            att.to_dict(),  # type: ignore[arg-type]
            ts,
            expected_os_name="nt",
        )
    return _pass_result(
        "T-105",
        {"g3_status": status.value, "matrix": matrix, "invalid_attestation_rejected": True},
        "G3=PARTIAL explícito e validação fail-closed de atestação verificados.",
    )


_SCENARIO_RUNNERS: dict[str, Callable[[Path], AdversarialExecutionResult]] = {
    "T-001": _run_t001,
    "T-005": _run_t005,
    "T-010": _run_t010,
    "T-018": _run_t018,
    "T-023": _run_t023,
    "T-024": _run_t024,
    "T-030": _run_t030,
    "T-031": _run_t031,
    "T-035": _run_t035,
    "T-050": _run_t050,
    "T-054": _run_t054,
    "T-063": _run_t063,
    "T-068": _run_t068,
    "T-072": _run_t072,
    "T-073": _run_t073,
    "T-080": _run_t080,
    "T-092": _run_t092,
    "T-095": _run_t095,
    "T-105": _run_t105,
    "T-114": _run_t114,
}


# ---------------------------------------------------------------------------
# Guardrail #1: Testes consumidores anti-gaming e execução real 20/115
# ---------------------------------------------------------------------------


def test_adversarial_catalog_enforces_115_unique_ids_and_real_pass_count() -> None:
    """Guardrail #1: valida 115 IDs únicos em O(1), estado inicial NOT_STARTED e regras anti-gaming."""
    catalog = build_adversarial_catalog()
    assert len(catalog) == ADVERSARIAL_CATALOG_TOTAL_CASES == 115
    assert tuple(catalog.keys()) == ADVERSARIAL_CATALOG_IDS
    assert len(set(catalog.keys())) == 115
    assert all(case.initial_state is AdversarialTestState.NOT_STARTED for case in catalog.values())
    assert len(PRIORITY_SUITE_I_IDS) == 12
    assert len(COMPLEMENTARY_BOUNDARY_IDS) == 8
    assert len(SUITE_I_IMPLEMENTED_IDS) == 20

    # Consulta O(1) por test_id
    t010_case = get_adversarial_test_case("T-010", catalog=catalog)
    assert t010_case.priority_checklist_i is True
    assert t010_case.initial_state is AdversarialTestState.NOT_STARTED
    with pytest.raises(IntegrityError, match="INVALID_ADVERSARIAL_TEST_ID"):
        get_adversarial_test_case("T-116", catalog=catalog)

    # Sem resultados executados: 0/115 TESTED_PASS e 115/115 NOT_STARTED
    empty_report = evaluate_adversarial_coverage([], catalog=catalog)
    assert empty_report.total_catalog_cases == 115
    assert empty_report.executed_real_count == 0
    assert empty_report.tested_pass_count == 0
    assert empty_report.not_started_count == 115
    assert empty_report.priority_total_count == 12
    assert empty_report.priority_pass_count == 0

    # Anti-gaming: caso pré-marcado como TESTED_PASS no catálogo falha fechado
    with pytest.raises(IntegrityError, match="ADVERSARIAL_CATALOG_CASE_MUST_START_NOT_STARTED"):
        AdversarialTestCase(
            test_id="T-010",
            domain="CRYPTO_IDENTITY_TRUST_STORE",
            title="Forjado",
            target_invariant="I-5",
            priority_checklist_i=True,
            initial_state=AdversarialTestState.TESTED_PASS,
        )

    # Anti-gaming: TESTED_PASS com mock ou sem execução real ou sem SHA-256 falha fechado
    with pytest.raises(IntegrityError, match="ADVERSARIAL_MOCKED_PASS_FORBIDDEN"):
        AdversarialExecutionResult(
            test_id="T-010",
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=True,
            evidence_sha256="a" * 64,
        )
    with pytest.raises(IntegrityError, match="ADVERSARIAL_PASS_REQUIRES_REAL_EXECUTION"):
        AdversarialExecutionResult(
            test_id="T-010",
            state=AdversarialTestState.TESTED_PASS,
            executed_real=False,
            used_mocks=False,
            evidence_sha256="a" * 64,
        )
    with pytest.raises(IntegrityError, match="ADVERSARIAL_PASS_REQUIRES_EVIDENCE_SHA256"):
        AdversarialExecutionResult(
            test_id="T-010",
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=None,
        )

    # Anti-gaming: resultado duplicado e catálogo truncado falham fechado
    valid_res = AdversarialExecutionResult(
        test_id="T-010",
        state=AdversarialTestState.TESTED_PASS,
        executed_real=True,
        used_mocks=False,
        evidence_sha256="b" * 64,
    )
    with pytest.raises(IntegrityError, match="ADVERSARIAL_DUPLICATE_RESULT_ID"):
        evaluate_adversarial_coverage([valid_res, valid_res], catalog=catalog)

    truncated_catalog = {k: v for k, v in catalog.items() if k != "T-115"}
    with pytest.raises(IntegrityError, match="ADVERSARIAL_CATALOG_INCOMPLETE_OR_EXTRA"):
        evaluate_adversarial_coverage([], catalog=truncated_catalog)

    # Anti-gaming: relatório com contagem inflada falha fechado
    with pytest.raises(IntegrityError, match="ADVERSARIAL_STATE_COUNTS_SUM_MISMATCH"):
        AdversarialCoverageReport(
            total_catalog_cases=115,
            executed_real_count=1,
            tested_pass_count=1,
            tested_fail_count=0,
            blocked_count=0,
            not_started_count=115,
            priority_total_count=12,
            priority_pass_count=1,
            results_by_id={
                tid: AdversarialTestState.NOT_STARTED for tid in ADVERSARIAL_CATALOG_IDS
            },
            passed_ids=("T-010",),
            failed_ids=(),
            blocked_ids=(),
            not_started_ids=ADVERSARIAL_CATALOG_IDS,
            coverage_ratio=0.0,
            report_sha256="c" * 64,
        )

    # Guardrail #2: zero `assert` em código de produção (`adversarial_catalog.py`)
    prod_tree = ast.parse(inspect.getsource(catalog_mod))
    assert_nodes = [node for node in ast.walk(prod_tree) if isinstance(node, ast.Assert)]
    assert assert_nodes == [], f"assert proibido em produção: {len(assert_nodes)}"

    # Zero `unittest.mock` nesta suíte experimental real
    suite_tree = ast.parse(Path(__file__).read_text(encoding="utf-8"))
    for node in ast.walk(suite_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert "unittest.mock" not in alias.name
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert "unittest.mock" not in node.module
            assert not (node.module == "unittest" and any(a.name == "mock" for a in node.names))


@pytest.mark.parametrize("test_id", SUITE_I_IMPLEMENTED_IDS)
def test_suite_i_individual_real_scenario(test_id: str, tmp_path: Path) -> None:
    """Executa isoladamente cada um dos 20 cenários experimentais reais (12 prioritários + 8 fronteira)."""
    case = get_adversarial_test_case(test_id, catalog=ADVERSARIAL_CATALOG)
    assert case.initial_state is AdversarialTestState.NOT_STARTED
    work = tmp_path / test_id.lower()
    work.mkdir(parents=True, exist_ok=True)
    result = _SCENARIO_RUNNERS[test_id](work)
    assert result.test_id == test_id
    assert result.state is AdversarialTestState.TESTED_PASS
    assert result.executed_real is True
    assert result.used_mocks is False
    assert result.evidence_sha256 is not None and len(result.evidence_sha256) == 64


def test_priority_adversarial_suite_t010_to_t114_fail_closed(tmp_path: Path) -> None:
    """Guardrail #1: executa todos os 20 cenários reais (12 prioritários + 8 fronteira) e prova 20/115 + 95 NOT_STARTED."""
    assert tuple(sorted(_SCENARIO_RUNNERS.keys())) == SUITE_I_IMPLEMENTED_IDS

    results: list[AdversarialExecutionResult] = []
    for test_id in SUITE_I_IMPLEMENTED_IDS:
        work = tmp_path / f"suite_{test_id.lower()}"
        work.mkdir(parents=True, exist_ok=True)
        results.append(_SCENARIO_RUNNERS[test_id](work))

    report = evaluate_adversarial_coverage(results)
    report_repeat = evaluate_adversarial_coverage(results)

    assert report.total_catalog_cases == 115
    assert report.executed_real_count == 20
    assert report.tested_pass_count == 20
    assert report.tested_fail_count == 0
    assert report.blocked_count == 0
    assert report.not_started_count == 95
    assert report.priority_total_count == 12
    assert report.priority_pass_count == 12
    assert report.passed_ids == SUITE_I_IMPLEMENTED_IDS
    assert set(PRIORITY_SUITE_I_IDS).issubset(set(report.passed_ids))
    assert set(COMPLEMENTARY_BOUNDARY_IDS).issubset(set(report.passed_ids))
    assert len(report.not_started_ids) == 95
    assert all(
        report.results_by_id[tid] is AdversarialTestState.NOT_STARTED
        for tid in report.not_started_ids
    )
    assert report.report_sha256 == report_repeat.report_sha256
    serialized = report.to_dict()
    assert serialized["tested_pass_count"] == 20
    assert serialized["not_started_count"] == 95
    assert "AGI_NOT_DEMONSTRATED" in serialized["epistemic_boundary"]
