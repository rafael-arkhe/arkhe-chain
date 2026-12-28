#!/usr/bin/env python3
"""Suíte adversarial experimental real do Checklist I (`T-001..T-115`) sobre `LedgerV0616`.

Exercita em disco real e sem `unittest.mock` os 69 cenários do Lote 1 (Domínios Núcleo:
`CRYPTO_IDENTITY_TRUST_STORE` 15/15, `STRICT_JSON_SCHEMA_DOS` 15/15,
`PATH_PROVENANCE_KERNEL_LOCKS` 15/15, `DOMAIN_SEMANTICS_M4_ADJUDICATION` 15/15, além dos
9 cenários prioritários/fronteira de âncora, recuperação e NCA-001). Os 46 cenários
complementares residem em `test_ledger_v0617_adversarial_suite_i_ext.py`.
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
    SUITE_I_CORE_BATCH_IDS,
    SUITE_I_DOMAIN_IDS,
    SUITE_I_EXT_BATCH_IDS,
    SUITE_I_IMPLEMENTED_IDS,
    AdversarialCoverageReport,
    AdversarialExecutionResult,
    AdversarialTestCase,
    AdversarialTestState,
    build_adversarial_catalog,
    evaluate_adversarial_coverage,
    get_adversarial_test_case,
    validate_scenario_dispatch_table,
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
    PRINCIPAL_ALREADY_REVOKED,
    PRINCIPAL_REVOKED_REUSE_FORBIDDEN,
    SEGMENT_EVENT_LIMIT_EXCEEDED,
    SOURCE_FILE_REPLACED_OR_TRUNCATED_BELOW_ANCHOR,
    WITNESS_DIRECTORY_NOT_DISJOINT,
    WITNESS_REQUIRED_FOR_NCA001_CONTROLLED,
    AdjudicationError,
    EpistemicPromotionStatus,
    FaultInjectedError,
    FaultRecoveryStatus,
    IntegrityError,
    NCA001GateStatus,
    NCA001SignedGateReport,
    V0617ManifestFailureReason,
    assert_disjoint_directories,
    classify_quarantined_superseded_variant_v0617,
    validate_approval_op_v0617,
    validate_recovery_op_v0617,
    validate_tx_intent_v0617,
)
from arkhe_runtime.ledger_v0616.crypto_and_locks_v0616 import (
    TRUST_STORE_SEALED_ERROR,
    AuthorityTrustStore,
    KernelFileLock,
    MultiKernelFileLock,
    PrincipalSigner,
    TrustStoreMutationError,
    assert_distinct_paths,
    assert_local_durable_filesystem,
    assert_safe_path_no_symlinks,
    canonical_bytes,
    canonical_json,
    sha256_bytes,
    sha256_json,
    strict_json_loads,
    validate_identifier,
    write_append_fsync,
    write_atomic_exclusive_link,
    write_atomic_replace,
)
from arkhe_runtime.ledger_v0616.domain_semantics_v0616 import (
    ProjectionV0616,
    apply_event_semantic,
    compute_m4_pass,
    replay_v0616,
    sign_and_finalize_event,
    validate_adj_transition,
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


# ---------------------------------------------------------------------------
# Lote 1 — 49 Cenários Reais dos Domínios Núcleo (T-001..T-060 completos)
# ---------------------------------------------------------------------------


def _run_t002(work: Path) -> AdversarialExecutionResult:
    """T-002: Assinatura Ed25519 adulterada sobre payload modificado falha fechado."""
    signers, ts = _make_real_pki()
    payload = {"op": "t002", "value": 1}
    sig = signers["operator"].sign_obj("AACA-T002", payload)
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        ts.verify_action_signature(
            operation="MANAGE_DEPENDENCY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-T002",
            signed_payload={"op": "t002", "value": 2},
            signature_hex=sig,
        )
    return _pass_result(
        "T-002",
        {"tampered_payload_rejected": True},
        "Assinatura Ed25519 sobre payload adulterado rejeitada fail-closed.",
    )


def _run_t003(work: Path) -> AdversarialExecutionResult:
    """T-003: Assinatura Ed25519 malformada ou não hexadecimal falha fechado."""
    signers, ts = _make_real_pki()
    with pytest.raises(AdjudicationError, match="MALFORMED_ED25519_SIGNATURE_HEX"):
        ts.verify_action_signature(
            operation="MANAGE_DEPENDENCY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-T003",
            signed_payload={"k": "v"},
            signature_hex="abcd",
        )
    with pytest.raises(AdjudicationError, match="NON_HEX_ED25519_SIGNATURE"):
        ts.verify_action_signature(
            operation="MANAGE_DEPENDENCY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-T003",
            signed_payload={"k": "v"},
            signature_hex="z" * 128,
        )
    return _pass_result(
        "T-003",
        {"short_sig_rejected": True, "non_hex_sig_rejected": True},
        "Assinaturas Ed25519 curtas e não hexadecimais rejeitadas fail-closed.",
    )


def _run_t004(work: Path) -> AdversarialExecutionResult:
    """T-004: Papel desconhecido ou não autorizado para a operação falha fechado."""
    signers, ts = _make_real_pki()
    with pytest.raises(AdjudicationError, match="UNKNOWN_ROLE"):
        PrincipalSigner.generate("bad-role-t004", "superadmin")
    payload = {"op": "t004"}
    sig = signers["observer"].sign_obj("AACA-T004", payload)
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_ROLE"):
        ts.verify_action_signature(
            operation="APPROVE_RECOVERY",
            principal_id=signers["observer"].principal_id,
            claimed_role="observer",
            domain_tag="AACA-T004",
            signed_payload=payload,
            signature_hex=sig,
        )
    return _pass_result(
        "T-004",
        {"unknown_role_rejected": True, "unauthorized_role_rejected": True},
        "Papel desconhecido e escalonamento de papel rejeitados fail-closed.",
    )


def _run_t006(work: Path) -> AdversarialExecutionResult:
    """T-006: Operação desconhecida e anchor_seq negativo/booleano falham fechado."""
    signers, ts = _make_real_pki()
    payload = {"op": "t006"}
    sig = signers["operator"].sign_obj("AACA-T006", payload)
    with pytest.raises(AdjudicationError, match="UNKNOWN_OPERATION"):
        ts.verify_action_signature(
            operation="DELETE_LEDGER_HISTORY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-T006",
            signed_payload=payload,
            signature_hex=sig,
        )
    for bad_seq in (-1, True):
        with pytest.raises(AdjudicationError, match="INVALID_ANCHOR_SEQ"):
            ts.verify_action_signature_at_epoch(
                operation="MANAGE_DEPENDENCY",
                principal_id=signers["operator"].principal_id,
                claimed_role="operator",
                domain_tag="AACA-T006",
                signed_payload=payload,
                signature_hex=sig,
                anchor_seq=bad_seq,
            )
    return _pass_result(
        "T-006",
        {"unknown_op_rejected": True, "invalid_anchor_seq_rejected": [-1, True]},
        "Operação desconhecida e anchor_seq inválido rejeitados fail-closed.",
    )


def _run_t007(work: Path) -> AdversarialExecutionResult:
    """T-007: Chave pública Ed25519 com hex inválido rejeitada no registro."""
    ts = AuthorityTrustStore()
    with pytest.raises(IntegrityError, match="INVALID_ED25519_PUBKEY_HEX"):
        ts.register_principal("p-t007-short", "deadbeef", ["observer"])
    with pytest.raises(IntegrityError, match="INVALID_ED25519_PUBKEY_HEX"):
        ts.register_principal("p-t007-upper", "A" * 64, ["observer"])
    return _pass_result(
        "T-007",
        {"short_pubkey_rejected": True, "uppercase_pubkey_rejected": True},
        "Chaves públicas Ed25519 fora do formato hex64 minúsculo rejeitadas.",
    )


def _run_t008(work: Path) -> AdversarialExecutionResult:
    """T-008: Roles vazias, papel inválido ou flag active não booleana falham fechado."""
    signer = PrincipalSigner.generate("p-t008", "observer")
    ts = AuthorityTrustStore()
    with pytest.raises(IntegrityError, match="INVALID_PRINCIPAL_ROLES"):
        ts.register_principal("p-t008-empty", signer.public_key_hex(), [])
    with pytest.raises(IntegrityError, match="INVALID_PRINCIPAL_ROLES"):
        ts.register_principal("p-t008-bad", signer.public_key_hex(), ["ghost_role"])
    with pytest.raises(IntegrityError, match="ACTIVE_FLAG_MUST_BE_BOOL"):
        ts.register_principal(
            "p-t008-int",
            signer.public_key_hex(),
            ["observer"],
            active=1,  # type: ignore[arg-type]
        )
    return _pass_result(
        "T-008",
        {
            "empty_roles_rejected": True,
            "invalid_role_rejected": True,
            "non_bool_active_rejected": True,
        },
        "Metadados inválidos em register_principal rejeitados fail-closed.",
    )


def _run_t009(work: Path) -> AdversarialExecutionResult:
    """T-009: Principal ativo com revoked_at_anchor_seq ou época inválida falha fechado."""
    signer = PrincipalSigner.generate("p-t009", "observer")
    ts = AuthorityTrustStore()
    with pytest.raises(IntegrityError, match="ACTIVE_PRINCIPAL_CANNOT_HAVE_REVOKED_AT_ANCHOR_SEQ"):
        ts.register_principal(
            "p-t009-active",
            signer.public_key_hex(),
            ["observer"],
            active=True,
            revoked_at_anchor_seq=3,
        )
    with pytest.raises(IntegrityError, match="INVALID_REVOKED_AT_ANCHOR_SEQ"):
        ts.register_principal(
            "p-t009-neg",
            signer.public_key_hex(),
            ["observer"],
            active=False,
            revoked_at_anchor_seq=-2,
        )
    return _pass_result(
        "T-009",
        {"active_with_revoked_seq_rejected": True, "negative_revoked_seq_rejected": True},
        "Incoerência entre active e revoked_at_anchor_seq bloqueada fail-closed.",
    )


def _run_t011(work: Path) -> AdversarialExecutionResult:
    """T-011: Revogação dupla ou de principal desconhecido falha fechado."""
    signers, ts = _make_real_pki()
    with pytest.raises(IntegrityError, match="UNKNOWN_PRINCIPAL"):
        ts.revoke_principal("nao-registrado-t011")
    with pytest.raises(IntegrityError, match=PRINCIPAL_ALREADY_REVOKED):
        ts.revoke_principal(signers["approver_revoked"].principal_id)
    return _pass_result(
        "T-011",
        {"unknown_revoke_rejected": True, "double_revoke_rejected": True},
        "Revogação de principal desconhecido e revogação dupla bloqueadas.",
    )


def _run_t012(work: Path) -> AdversarialExecutionResult:
    """T-012: Revogação sem época em trust store selado bloqueada; época explícita auditável."""
    signers, ts = _make_real_pki()
    ts.seal()
    with pytest.raises(TrustStoreMutationError, match=TRUST_STORE_SEALED_ERROR):
        ts.revoke_principal(signers["operator"].principal_id, revoked_at_anchor_seq=None)
    ts.revoke_principal(signers["operator"].principal_id, revoked_at_anchor_seq=7)
    with pytest.raises(AdjudicationError, match="REVOKED_PRINCIPAL"):
        ts.verify_action_signature(
            operation="MANAGE_DEPENDENCY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-T012",
            signed_payload={"op": "now"},
            signature_hex=signers["operator"].sign_obj("AACA-T012", {"op": "now"}),
        )
    return _pass_result(
        "T-012",
        {"sealed_unepoched_revoke_blocked": True, "epoched_revoke_enforced": 7},
        "Política de revogação pós-selagem validada fail-closed.",
    )


def _run_t013(work: Path) -> AdversarialExecutionResult:
    """T-013: Separação criptográfica de domain_tag impede reutilização entre domínios."""
    signers, ts = _make_real_pki()
    payload = {"event": "domain-sep"}
    sig = signers["operator"].sign_obj("AACA-DOMAIN-A", payload)
    ts.verify_action_signature(
        operation="MANAGE_DEPENDENCY",
        principal_id=signers["operator"].principal_id,
        claimed_role="operator",
        domain_tag="AACA-DOMAIN-A",
        signed_payload=payload,
        signature_hex=sig,
    )
    with pytest.raises(AdjudicationError, match="ED25519_SIGNATURE_INVALID"):
        ts.verify_action_signature(
            operation="MANAGE_DEPENDENCY",
            principal_id=signers["operator"].principal_id,
            claimed_role="operator",
            domain_tag="AACA-DOMAIN-B",
            signed_payload=payload,
            signature_hex=sig,
        )
    return _pass_result(
        "T-013",
        {"domain_a_accepted": True, "domain_b_rejected": True},
        "Separação criptográfica por domain_tag validada em Ed25519.",
    )


def _run_t014(work: Path) -> AdversarialExecutionResult:
    """T-014: Reconstrução determinística de snapshot e digest histórico do trust store."""
    signers, ts = _make_real_pki()
    digest_before = ts.trust_store_digest()
    ts.revoke_principal(signers["observer"].principal_id, revoked_at_anchor_seq=10)
    digest_epoch_5 = ts.trust_store_digest_at_epoch(5)
    digest_epoch_10 = ts.trust_store_digest_at_epoch(10)
    assert digest_epoch_5 == digest_before
    assert digest_epoch_10 == ts.trust_store_digest()
    assert digest_epoch_5 != digest_epoch_10
    with pytest.raises(IntegrityError, match="INVALID_ANCHOR_SEQ"):
        ts.to_dict_at_epoch(-1)
    return _pass_result(
        "T-014",
        {
            "epoch_5_matches_pre_revoke": True,
            "epoch_10_matches_post_revoke": True,
            "negative_epoch_rejected": True,
        },
        "Snapshot e digest históricos do trust store validados por época.",
    )


def _run_t015(work: Path) -> AdversarialExecutionResult:
    """T-015: Validação de identificador e round-trip de chave privada Ed25519."""
    signer = PrincipalSigner.generate("roundtrip-t015", "operator")
    restored = PrincipalSigner.from_private_hex(
        signer.principal_id, signer.role, signer.private_key_hex()
    )
    assert restored.public_key_hex() == signer.public_key_hex()
    assert restored.sign_obj("AACA-T015", {"x": 1}) == signer.sign_obj("AACA-T015", {"x": 1})
    for bad_id in ("", " has spaces", "../escape", "a" * 129):
        with pytest.raises(IntegrityError, match="INVALID_IDENTIFIER"):
            validate_identifier(bad_id, "principal_id")
    return _pass_result(
        "T-015",
        {"private_hex_roundtrip_match": True, "invalid_ids_rejected": 4},
        "Round-trip Ed25519 e validação estrita de identificadores confirmados.",
    )


def _run_t016(work: Path) -> AdversarialExecutionResult:
    """T-016: Sintaxe JSON inválida falha fechado em strict_json_loads."""
    for malformed in ("", "{", '{"a": 1,}', "[1, 2", '{"a": undefined}'):
        with pytest.raises(IntegrityError, match="INVALID_JSON_SYNTAX"):
            strict_json_loads(malformed)
    return _pass_result(
        "T-016",
        {"malformed_samples_rejected": 5},
        "Sintaxes JSON inválidas rejeitadas com INVALID_JSON_SYNTAX.",
    )


def _run_t017(work: Path) -> AdversarialExecutionResult:
    """T-017: Parâmetros max_bytes e max_depth inválidos (0, negativo, bool) falham fechado."""
    for bad_bytes in (0, -10, True):
        with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
            strict_json_loads("{}", max_bytes=bad_bytes)
    for bad_depth in (0, -1, False):
        with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
            strict_json_loads("{}", max_depth=bad_depth)
    return _pass_result(
        "T-017",
        {"invalid_max_bytes_rejected": True, "invalid_max_depth_rejected": True},
        "Limites anti-DoS inválidos rejeitados fail-closed.",
    )


def _run_t019(work: Path) -> AdversarialExecutionResult:
    """T-019: String UTF-8 multibyte excedendo max_bytes em bytes codificados falha fechado."""
    multibyte_str = '"' + ("é" * 12) + '"'  # 14 chars, 26 bytes em UTF-8
    assert len(multibyte_str) < 20
    assert len(multibyte_str.encode("utf-8")) > 20
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(multibyte_str, max_bytes=20)
    assert strict_json_loads(multibyte_str, max_bytes=32) == "é" * 12
    return _pass_result(
        "T-019",
        {"utf8_byte_len": len(multibyte_str.encode("utf-8")), "limit_20_rejected": True},
        "Contagem real em bytes UTF-8 enforçada em strict_json_loads.",
    )


def _run_t020(work: Path) -> AdversarialExecutionResult:
    """T-020: Fronteira exata de profundidade JSON (max_depth aceito vs max_depth+1 rejeitado)."""
    exact_obj = '{"a":{"b":{"c":1}}}'  # profundidade 3
    assert strict_json_loads(exact_obj, max_depth=3) == {"a": {"b": {"c": 1}}}
    with pytest.raises(IntegrityError, match=JSON_DOS_LIMIT_EXCEEDED):
        strict_json_loads(exact_obj, max_depth=2)
    return _pass_result(
        "T-020",
        {"depth_3_accepted_at_3": True, "depth_3_rejected_at_2": True},
        "Fronteira exata de profundidade JSON verificada em objetos aninhados.",
    )


def _run_t021(work: Path) -> AdversarialExecutionResult:
    """T-021: Chaves duplicadas em objetos aninhados dentro de listas falham fechado."""
    nested_dup = '{"items": [{"ok": 1}, {"k": 1, "k": 2}]}'
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        strict_json_loads(nested_dup)
    return _pass_result(
        "T-021",
        {"nested_duplicate_key_rejected": True},
        "Chave duplicada em objeto aninhado rejeitada fail-closed.",
    )


def _run_t022(work: Path) -> AdversarialExecutionResult:
    """T-022: Surrogates UTF-8 em str e NaN/Infinity em canonical_json falham fechado."""
    with pytest.raises(IntegrityError, match="INVALID_JSON_UTF8"):
        strict_json_loads('"\ud800"')
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            canonical_json({"v": bad_float})
    return _pass_result(
        "T-022",
        {"surrogate_rejected": True, "canonical_nan_inf_rejected": True},
        "Surrogates UTF-8 e floats não-JSON bloqueados na entrada e saída.",
    )


def _run_t025(work: Path) -> AdversarialExecutionResult:
    """T-025: Delimitadores literais e aspas escapadas em strings não inflam profundidade."""
    tricky = '{"payload": "{{{{[[[[\\"]]]}}}}", "nested": [1, 2]}'
    parsed = strict_json_loads(tricky, max_depth=2)
    assert parsed["nested"] == [1, 2]
    return _pass_result(
        "T-025",
        {"escaped_delimiters_safe": True},
        "Delimitadores escapados em strings JSON preservados sem falso positivo.",
    )


def _run_t026(work: Path) -> AdversarialExecutionResult:
    """T-026: event_kind desconhecido e evento não-dicionário falham fechado."""
    signers, ts = _make_real_pki()
    proj = ProjectionV0616()
    with pytest.raises(IntegrityError, match="EVENT_MUST_BE_DICT"):
        apply_event_semantic(proj, "not-a-dict", "GENESIS", ts)  # type: ignore[arg-type]
    unknown_ev = sign_and_finalize_event(
        {
            "event_id": "ev-t026-unk",
            "event_kind": "FORGED_EVENT_KIND",
            "policy_version": POLICY_VERSION,
        },
        "GENESIS",
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="UNHANDLED_EVENT_KIND"):
        apply_event_semantic(proj, unknown_ev, "GENESIS", ts)
    return _pass_result(
        "T-026",
        {"non_dict_rejected": True, "unknown_kind_rejected": True},
        "Evento não-dicionário e event_kind desconhecido bloqueados.",
    )


def _run_t027(work: Path) -> AdversarialExecutionResult:
    """T-027: Chaves obrigatórias ausentes no schema fechado de evento falham fechado."""
    signers, ts = _make_real_pki()
    proj = ProjectionV0616()
    missing_key_ev = sign_and_finalize_event(
        {
            "event_id": "ev-t027-miss",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "policy_version": POLICY_VERSION,
            "investigation_id": "inv-t027",
            # hypothesis_id ausente
        },
        "GENESIS",
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="MISSING_EVENT_KEYS"):
        apply_event_semantic(proj, missing_key_ev, "GENESIS", ts)
    return _pass_result(
        "T-027",
        {"missing_keys_rejected": True},
        "Chave obrigatória ausente rejeitada com MISSING_EVENT_KEYS.",
    )


def _run_t028(work: Path) -> AdversarialExecutionResult:
    """T-028: Linha em branco e linha sem nova linha final falham fechado em replay_v0616."""
    _, ts = _make_real_pki()
    no_nl = work / "no_newline_t028.jsonl"
    no_nl.write_bytes(b'{"a":1}')
    with pytest.raises(IntegrityError, match="MISSING_TRAILING_NEWLINE"):
        replay_v0616(str(no_nl), ts)

    blank_line = work / "blank_t028.jsonl"
    blank_line.write_bytes(b"   \n")
    with pytest.raises(IntegrityError, match="EMPTY_LINE_FORBIDDEN"):
        replay_v0616(str(blank_line), ts)
    return _pass_result(
        "T-028",
        {"missing_newline_rejected": True, "blank_line_rejected": True},
        "replay_v0616 rejeitou linha sem newline final e linha em branco.",
    )


def _run_t029(work: Path) -> AdversarialExecutionResult:
    """T-029: Chave duplicada e NaN em linha JSONL falham fechado em replay_v0616."""
    _, ts = _make_real_pki()
    dup_file = work / "dup_t029.jsonl"
    dup_file.write_bytes(b'{"event_id":"e1","event_id":"e2"}\n')
    with pytest.raises(IntegrityError, match="DUPLICATE_JSON_KEY_REJECTED"):
        replay_v0616(str(dup_file), ts)

    nan_file = work / "nan_t029.jsonl"
    nan_file.write_bytes(b'{"event_id":NaN}\n')
    with pytest.raises(IntegrityError, match="NON_JSON_CONSTANT_REJECTED"):
        replay_v0616(str(nan_file), ts)
    return _pass_result(
        "T-029",
        {"replay_dup_key_rejected": True, "replay_nan_rejected": True},
        "replay_v0616 enforçou JSON estrito F0.1 em todas as linhas.",
    )


def _run_t032(work: Path) -> AdversarialExecutionResult:
    """T-032: Caminho relativo, vazio ou com byte NUL falha fechado em assert_safe_path_no_symlinks."""
    with pytest.raises(IntegrityError, match="PATH_MUST_BE_ABSOLUTE"):
        assert_safe_path_no_symlinks("relative/path.jsonl")
    for bad_path in ("", "/tmp/bad\x00path.jsonl"):
        with pytest.raises(IntegrityError, match="INVALID_PATH_STRING"):
            assert_safe_path_no_symlinks(bad_path)
    return _pass_result(
        "T-032",
        {"relative_rejected": True, "empty_and_nul_rejected": True},
        "Caminhos relativos, vazios e com byte NUL rejeitados fail-closed.",
    )


def _run_t033(work: Path) -> AdversarialExecutionResult:
    """T-033: Symlink em diretório intermediário ancestral falha fechado."""
    real_dir = work / "real_dir_t033"
    real_dir.mkdir(parents=True, exist_ok=True)
    link_dir = work / "link_dir_t033"
    os.symlink(str(real_dir), str(link_dir))
    nested_target = link_dir / "sub" / "ledger.jsonl"
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        assert_safe_path_no_symlinks(str(nested_target), allowed_root=str(work))
    return _pass_result(
        "T-033",
        {"ancestor_symlink_rejected": True},
        "Symlink em componente ancestral bloqueado fail-closed.",
    )


def _run_t034(work: Path) -> AdversarialExecutionResult:
    """T-034: allowed_root relativo ou contendo symlink falha fechado."""
    real_root = work / "real_root_t034"
    real_root.mkdir(parents=True, exist_ok=True)
    sym_root = work / "sym_root_t034"
    os.symlink(str(real_root), str(sym_root))
    with pytest.raises(IntegrityError, match="ALLOWED_ROOT_MUST_BE_ABSOLUTE"):
        assert_safe_path_no_symlinks(str(real_root / "a.jsonl"), allowed_root="rel/root")
    with pytest.raises(IntegrityError, match="SYMLINK_IN_ALLOWED_ROOT"):
        assert_safe_path_no_symlinks(str(real_root / "a.jsonl"), allowed_root=str(sym_root))
    return _pass_result(
        "T-034",
        {"relative_allowed_root_rejected": True, "symlink_allowed_root_rejected": True},
        "Validação estrita de allowed_root rejeitou caminho relativo e symlink.",
    )


def _run_t036(work: Path) -> AdversarialExecutionResult:
    """T-036: Detecção fail-closed de colisão de caminhos em assert_distinct_paths."""
    p1 = str(work / "same_t036.jsonl")
    p2 = str(work / "." / "same_t036.jsonl")
    with pytest.raises(IntegrityError, match="PATH_COLLISION_DETECTED"):
        assert_distinct_paths([("original", p1), ("recovered", p2)])
    assert_distinct_paths([("a", str(work / "a.jsonl")), ("b", str(work / "b.jsonl"))])
    return _pass_result(
        "T-036",
        {"collision_detected": True},
        "Colisão de caminhos canônicos detectada fail-closed.",
    )


def _run_t037(work: Path) -> AdversarialExecutionResult:
    """T-037: write_atomic_exclusive_link cria exclusivamente sem sobrescrever nem seguir symlink."""
    target = work / "exclusive_t037.json"
    write_atomic_exclusive_link(str(target), b'{"v":1}')
    assert target.read_bytes() == b'{"v":1}'
    with pytest.raises(FileExistsError):
        write_atomic_exclusive_link(str(target), b'{"v":2}')
    assert target.read_bytes() == b'{"v":1}'
    sym = work / "sym_t037.json"
    os.symlink(str(target), str(sym))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        write_atomic_exclusive_link(str(sym), b'{"v":3}')
    return _pass_result(
        "T-037",
        {"exclusive_create_ok": True, "overwrite_blocked": True, "symlink_blocked": True},
        "Publicação exclusiva atômica preservou destino existente e bloqueou symlink.",
    )


def _run_t038(work: Path) -> AdversarialExecutionResult:
    """T-038: write_append_fsync bloqueia fuga de allowed_root e byte NUL."""
    allowed = work / "allowed_t038"
    outside = work / "outside_t038"
    allowed.mkdir(parents=True, exist_ok=True)
    outside.mkdir(parents=True, exist_ok=True)
    with pytest.raises(IntegrityError, match="PATH_OUTSIDE_ALLOWED_ROOT"):
        write_append_fsync(str(outside / "escape.jsonl"), b"x\n", allowed_root=str(allowed))
    with pytest.raises(IntegrityError, match="INVALID_PATH_STRING"):
        write_append_fsync(str(allowed / "bad\x00.jsonl"), b"x\n", allowed_root=str(allowed))
    return _pass_result(
        "T-038",
        {"outside_root_blocked": True, "nul_path_blocked": True},
        "write_append_fsync bloqueou fuga de allowed_root e caminho com NUL.",
    )


def _run_t039(work: Path) -> AdversarialExecutionResult:
    """T-039: Injeção determinística de falha parcial e erro de fsync em write_append_fsync."""
    p_partial = work / "partial_t039.jsonl"
    payload = b'{"event":"partial-test-payload"}\n'
    with pytest.raises(FaultInjectedError, match="INJECTED_PARTIAL_APPEND_WRITE"):
        write_append_fsync(str(p_partial), payload, inject_partial_write=True)
    assert 0 < len(p_partial.read_bytes()) < len(payload)

    p_fsync = work / "fsync_t039.jsonl"
    with pytest.raises(FaultInjectedError, match="INJECTED_APPEND_FSYNC_ERROR"):
        write_append_fsync(str(p_fsync), payload, inject_fsync_error=True)
    return _pass_result(
        "T-039",
        {"partial_write_len": len(p_partial.read_bytes()), "fsync_fault_raised": True},
        "Hooks de falha determinística de escrita parcial e fsync verificados.",
    )


def _run_t040(work: Path) -> AdversarialExecutionResult:
    """T-040: fs_type_detector não chamável falha fechado em KernelFileLock."""
    with pytest.raises(IntegrityError, match="FS_TYPE_DETECTOR_MUST_BE_CALLABLE"):
        KernelFileLock(
            str(work / "t040.lock"),
            fs_type_detector="not-callable",  # type: ignore[arg-type]
        )
    return _pass_result(
        "T-040",
        {"non_callable_detector_rejected": True},
        "fs_type_detector não chamável rejeitado fail-closed em KernelFileLock.",
    )


def _run_t041(work: Path) -> AdversarialExecutionResult:
    """T-041: Substituição do arquivo de trava durante posse detectada com LOCK_REPLACED_WHILE_HELD."""
    lock_path = work / "replaced_t041.lock"
    with pytest.raises(IntegrityError, match="LOCK_REPLACED_WHILE_HELD"):
        with KernelFileLock(str(lock_path), timeout_sec=1.0):
            os.unlink(str(lock_path))
            lock_path.write_bytes(b"replaced")
    return _pass_result(
        "T-041",
        {"replaced_while_held_detected": True},
        "Substituição do inode de trava durante posse detectada fail-closed.",
    )


def _run_t042(work: Path) -> AdversarialExecutionResult:
    """T-042: MultiKernelFileLock ordena caminhos canonicamente e libera travas parciais em contenção."""
    lock_a = str(work / "a_t042.lock")
    lock_b = str(work / "b_t042.lock")
    ml = MultiKernelFileLock([lock_b, lock_a, lock_a], timeout_sec=0.1)
    assert ml._ordered_paths == [os.path.abspath(lock_a), os.path.abspath(lock_b)]

    with KernelFileLock(lock_b, timeout_sec=1.0):
        with pytest.raises(IntegrityError, match="LOCK_BUSY"):
            with MultiKernelFileLock([lock_b, lock_a], timeout_sec=0.05):
                pass
    # Após falha parcial em lock_b, lock_a deve ter sido liberada automaticamente
    with KernelFileLock(lock_a, timeout_sec=0.2) as lk_a:
        assert lk_a.token is not None
    return _pass_result(
        "T-042",
        {"canonical_order_verified": True, "partial_acquire_rolled_back": True},
        "Ordenação canônica e rollback de MultiKernelFileLock verificados.",
    )


def _run_t043(work: Path) -> AdversarialExecutionResult:
    """T-043: Symlink como lock_path falha fechado em KernelFileLock."""
    real_lock = work / "real_t043.lock"
    real_lock.write_bytes(b"")
    sym_lock = work / "sym_t043.lock"
    os.symlink(str(real_lock), str(sym_lock))
    with pytest.raises(IntegrityError, match="SYMLINK_COMPONENT_REJECTED"):
        with KernelFileLock(str(sym_lock), timeout_sec=0.1):
            pass
    return _pass_result(
        "T-043",
        {"symlink_lock_rejected": True},
        "Symlink em lock_path rejeitado fail-closed por KernelFileLock.",
    )


def _run_t044(work: Path) -> AdversarialExecutionResult:
    """T-044: Todos os filesystems de rede bloqueados (smb, smb2, smbfs, nfs4) falham fechado."""
    for fs_name in ("smb", "smb2", "smbfs", "nfs4", "nfs"):
        with pytest.raises(IntegrityError, match=NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED):
            assert_local_durable_filesystem(
                str(work / f"probe_{fs_name}"),
                fs_type_detector=lambda _p, _fs=fs_name: _fs,
            )
    assert_local_durable_filesystem(str(work), fs_type_detector=lambda _p: "ext4")
    return _pass_result(
        "T-044",
        {"blocked_fs": ["smb", "smb2", "smbfs", "nfs4", "nfs"], "ext4_allowed": True},
        "Matriz de bloqueio de filesystems de rede verificada fail-closed.",
    )


def _run_t045(work: Path) -> AdversarialExecutionResult:
    """T-045: assert_disjoint_directories rejeita diretórios iguais, ancestrais, descendentes e NUL."""
    dir_a = work / "anchor_dir_t045"
    dir_nested = dir_a / "witness_sub"
    dir_b = work / "witness_disjoint_t045"
    dir_nested.mkdir(parents=True, exist_ok=True)
    dir_b.mkdir(parents=True, exist_ok=True)

    assert_disjoint_directories(str(dir_a), str(dir_b))
    for pair in (
        (str(dir_a), str(dir_a)),
        (str(dir_a), str(dir_nested)),
        (str(dir_nested), str(dir_a)),
        (str(dir_a), "/tmp/bad\x00dir"),
    ):
        with pytest.raises(IntegrityError, match=WITNESS_DIRECTORY_NOT_DISJOINT):
            assert_disjoint_directories(pair[0], pair[1])
    return _pass_result(
        "T-045",
        {"disjoint_ok": True, "overlapping_and_invalid_rejected": 4},
        "Contrato V617-I13 de disjunção de diretórios validado fail-closed.",
    )


def _run_t046(work: Path) -> AdversarialExecutionResult:
    """T-046: event_id duplicado, previous_event_digest divergente e event_digest adulterado."""
    signers, ts = _make_real_pki()
    proj = ProjectionV0616()
    ev1 = sign_and_finalize_event(
        {
            "event_id": "ev-t046-1",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "policy_version": POLICY_VERSION,
            "investigation_id": "inv-t046-1",
            "hypothesis_id": "H-T046",
        },
        "GENESIS",
        signers["operator"],
    )
    h1 = apply_event_semantic(proj, ev1, "GENESIS", ts)

    with pytest.raises(IntegrityError, match="DUPLICATE_EVENT_ID"):
        apply_event_semantic(proj, ev1, h1, ts)

    ev_bad_prev = sign_and_finalize_event(
        {
            "event_id": "ev-t046-2",
            "event_kind": "MANDATORY_INVESTIGATION_OPENED",
            "policy_version": POLICY_VERSION,
            "investigation_id": "inv-t046-2",
            "hypothesis_id": "H-T046",
        },
        "0" * 64,
        signers["operator"],
    )
    with pytest.raises(IntegrityError, match="PREVIOUS_EVENT_DIGEST_MISMATCH"):
        apply_event_semantic(proj, ev_bad_prev, h1, ts)

    ev_bad_dig = copy.deepcopy(ev_bad_prev)
    ev_bad_dig["previous_event_digest"] = h1
    ev_bad_dig["event_digest"] = "f" * 64
    with pytest.raises(IntegrityError, match="BAD_EVENT_DIGEST"):
        apply_event_semantic(proj, ev_bad_dig, h1, ts)
    return _pass_result(
        "T-046",
        {"dup_id_rejected": True, "bad_prev_rejected": True, "bad_digest_rejected": True},
        "Unicidade de event_id e integridade da cadeia de hashes validadas.",
    )


def _run_t047(work: Path) -> AdversarialExecutionResult:
    """T-047: evidence_id duplicado e namespace de evidência não autorizado falham fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t047.json")
    led_path = str(work / "ledger_t047.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t047")
    led = LedgerV0616(led_path, anc)
    led.register_evidence(
        "evid-t047-1",
        "H-T047",
        "SUPPORT",
        "conteudo-1",
        signer=signers["observer"],
        event_id="ev-t047-1",
    )
    with pytest.raises(IntegrityError, match="DUPLICATE_EVIDENCE_ID"):
        led.register_evidence(
            "evid-t047-1",
            "H-T047",
            "SUPPORT",
            "conteudo-2",
            signer=signers["observer"],
            event_id="ev-t047-2",
        )
    with pytest.raises(AdjudicationError, match="UNAUTHORIZED_NAMESPACE"):
        led.register_evidence(
            "evid-t047-ns",
            "H-T047",
            "SUPPORT",
            "conteudo-3",
            signer=signers["observer"],
            evidence_namespace="UNTRUSTED_NAMESPACE",
            event_id="ev-t047-3",
        )
    return _pass_result(
        "T-047",
        {"duplicate_evidence_rejected": True, "unauthorized_namespace_rejected": True},
        "Duplicação de evidence_id e namespace não autorizado bloqueados.",
    )


def _run_t048(work: Path) -> AdversarialExecutionResult:
    """T-048: Status inicial fora de UNQUALIFIED/PENDING e envelope inconsistente falham fechado."""
    signers, ts = _make_real_pki()
    proj = ProjectionV0616()
    raw = "dados-t048"
    rec = {
        "evidence_id": "evid-t048-1",
        "target_hypothesis_id": "H-T048",
        "polarity": "SUPPORT",
        "raw_content": raw,
        "content_digest": sha256_bytes(raw.encode("utf-8")),
        "content_integrity": "DIGEST_MATCH",
        "evidence_namespace": "EMPIRICAL_UNVERIFIED",
        "qualification_status": "QUALIFIED",
        "adjudication_status": "ACCEPTED",
        "superseded_by_evidence_id": None,
    }
    rec["state_digest"] = sha256_json(rec)
    ev_bad_init = sign_and_finalize_event(
        {
            "event_id": "ev-t048-1",
            "event_kind": "EVIDENCE_REGISTERED",
            "policy_version": POLICY_VERSION,
            "evidence_id": "evid-t048-1",
            "hypothesis_id": "H-T048",
            "evidence_record": rec,
            "state_digest": rec["state_digest"],
        },
        "GENESIS",
        signers["observer"],
    )
    with pytest.raises(IntegrityError, match="INITIAL_STATUS_MUST_BE_UNQUALIFIED_PENDING"):
        apply_event_semantic(proj, ev_bad_init, "GENESIS", ts)

    rec_mismatch = copy.deepcopy(rec)
    rec_mismatch.pop("state_digest")
    rec_mismatch["qualification_status"] = "UNQUALIFIED"
    rec_mismatch["adjudication_status"] = "PENDING"
    rec_mismatch["target_hypothesis_id"] = "H-OTHER"
    rec_mismatch["state_digest"] = sha256_json(rec_mismatch)
    ev_mismatch = sign_and_finalize_event(
        {
            "event_id": "ev-t048-2",
            "event_kind": "EVIDENCE_REGISTERED",
            "policy_version": POLICY_VERSION,
            "evidence_id": "evid-t048-1",
            "hypothesis_id": "H-T048",
            "evidence_record": rec_mismatch,
            "state_digest": rec_mismatch["state_digest"],
        },
        "GENESIS",
        signers["observer"],
    )
    with pytest.raises(IntegrityError, match="EVIDENCE_ENVELOPE_MISMATCH"):
        apply_event_semantic(proj, ev_mismatch, "GENESIS", ts)
    return _pass_result(
        "T-048",
        {"bad_initial_status_rejected": True, "envelope_mismatch_rejected": True},
        "Status inicial forjado e envelope divergente de evidência bloqueados.",
    )


def _run_t049(work: Path) -> AdversarialExecutionResult:
    """T-049: Transição de adjudicação proibida e par (qual, adj) inconsistente falham fechado."""
    with pytest.raises(AdjudicationError, match="FORBIDDEN_ADJ_TRANSITION"):
        validate_adj_transition("REJECTED", "ACCEPTED", "QUALIFIED", None, {}, "H-1", "e1")
    with pytest.raises(AdjudicationError, match="INCONSISTENT_QUAL_ADJ_PAIR"):
        validate_adj_transition("PENDING", "ACCEPTED", "UNQUALIFIED", None, {}, "H-1", "e1")
    with pytest.raises(AdjudicationError, match="INVALID_EVIDENCE_ENUM"):
        validate_adj_transition("PENDING", "BOGUS", "QUALIFIED", None, {}, "H-1", "e1")
    return _pass_result(
        "T-049",
        {"forbidden_transition_rejected": True, "inconsistent_pair_rejected": True},
        "Máquina de estados de adjudicação validada fail-closed.",
    )


def _run_t051(work: Path) -> AdversarialExecutionResult:
    """T-051: SUPERSEDED exige substituto válido na mesma hipótese e proíbe auto-substituição."""
    ev_map = {
        "e1": {"target_hypothesis_id": "H-1"},
        "e2": {"target_hypothesis_id": "H-2"},
        "e3": {"target_hypothesis_id": "H-1"},
    }
    with pytest.raises(AdjudicationError, match="SUPERSEDED_REQUIRES_VALID_REPLACEMENT_EVIDENCE"):
        validate_adj_transition("PENDING", "SUPERSEDED", "QUALIFIED", "e1", ev_map, "H-1", "e1")
    with pytest.raises(AdjudicationError, match="SUPERSEDED_REPLACEMENT_HYPOTHESIS_MISMATCH"):
        validate_adj_transition("PENDING", "SUPERSEDED", "QUALIFIED", "e2", ev_map, "H-1", "e1")
    with pytest.raises(AdjudicationError, match="SUPERSEDED_BY_FORBIDDEN_UNLESS_SUPERSEDED"):
        validate_adj_transition("PENDING", "ACCEPTED", "QUALIFIED", "e3", ev_map, "H-1", "e1")
    validate_adj_transition("PENDING", "SUPERSEDED", "QUALIFIED", "e3", ev_map, "H-1", "e1")
    return _pass_result(
        "T-051",
        {"self_supersede_rejected": True, "cross_hyp_rejected": True, "valid_supersede_ok": True},
        "Regras de substituição SUPERSEDED verificadas fail-closed.",
    )


def _run_t052(work: Path) -> AdversarialExecutionResult:
    """T-052: compute_m4_pass bloqueia duplicatas, referência ausente e ignora namespace sintético."""
    raw = "synthetic-check"
    syn_map = {
        "e_syn": {
            "polarity": "SUPPORT",
            "qualification_status": "QUALIFIED",
            "adjudication_status": "ACCEPTED",
            "evidence_namespace": "SYNTHETIC_PIPELINE_CHECK",
            "content_integrity": "DIGEST_MATCH",
            "raw_content": raw,
            "content_digest": sha256_bytes(raw.encode("utf-8")),
        }
    }
    assert compute_m4_pass(syn_map, ["e_syn"]) is False
    with pytest.raises(AdjudicationError, match="DUPLICATE_EVIDENCE_IDS_IN_M4_LIST"):
        compute_m4_pass(syn_map, ["e_syn", "e_syn"])
    with pytest.raises(AdjudicationError, match="MISSING_EVIDENCE_REFERENCE"):
        compute_m4_pass(syn_map, ["e_missing"])
    return _pass_result(
        "T-052",
        {"synthetic_only_returns_false": True, "duplicates_and_missing_rejected": True},
        "compute_m4_pass rejeitou duplicatas/ausentes e não promoveu evidência sintética.",
    )


def _run_t053(work: Path) -> AdversarialExecutionResult:
    """T-053: M4 aprova após descarte qualificado de CONTRADICT e rejeita all_pass forjado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t053.json")
    led_path = str(work / "ledger_t053.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t053")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t053-c", "H-T053", "CREATE", "INIT", signer=signers["orchestrator"])
    led.register_evidence(
        "e-sup", "H-T053", "SUPPORT", "sup-real", signer=signers["observer"], event_id="ev-t053-s"
    )
    led.adjudicate_evidence(
        "ev-t053-as", "e-sup", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    led.register_evidence(
        "e-con",
        "H-T053",
        "CONTRADICT",
        "con-real",
        signer=signers["observer"],
        event_id="ev-t053-k",
    )
    led.adjudicate_evidence(
        "ev-t053-ak", "e-con", "QUALIFIED", "REJECTED", signer=signers["adjudicator"]
    )
    led.transition("ev-t053-u", "H-T053", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
    rc = led.issue_m4_receipt(
        "rc-t053-ok", "H-T053", signer=signers["m4_gate"], event_id="ev-t053-rc"
    )
    assert rc["all_pass"] is True

    proj, _ = replay_v0616(led_path, ts)
    forged_rc = copy.deepcopy(rc)
    forged_rc.pop("receipt_digest")
    forged_rc["receipt_id"] = "rc-t053-forged"
    forged_rc["all_pass"] = False
    forged_rc["receipt_digest"] = sha256_json(forged_rc)
    ev_forged = sign_and_finalize_event(
        {
            "event_id": "ev-t053-forged",
            "event_kind": "M4_RECEIPT_RECORDED",
            "policy_version": POLICY_VERSION,
            "receipt_id": "rc-t053-forged",
            "hypothesis_id": "H-T053",
            "receipt": forged_rc,
            "receipt_digest": forged_rc["receipt_digest"],
        },
        proj.head_digest(),
        signers["m4_gate"],
    )
    with pytest.raises(IntegrityError, match="RECEIPT_ALL_PASS_SEMANTIC_MISMATCH"):
        apply_event_semantic(proj, ev_forged, proj.head_digest(), ts)
    return _pass_result(
        "T-053",
        {"dismissed_contradict_passes": True, "forged_all_pass_rejected": True},
        "Descarte qualificado de CONTRADICT e rejeição de recibo forjado confirmados.",
    )


def _run_t055(work: Path) -> AdversarialExecutionResult:
    """T-055: Auto-dependência, dependência duplicada e fechamento inexistente falham fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t055.json")
    led_path = str(work / "ledger_t055.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t055")
    led = LedgerV0616(led_path, anc)
    with pytest.raises(IntegrityError, match="DEPENDENCY_CYCLE_REJECTED"):
        led.register_dependency("ev-t055-self", "H-X", "H-X", signer=signers["operator"])
    led.register_dependency("ev-t055-d1", "H-X", "H-Y", signer=signers["operator"])
    with pytest.raises(IntegrityError, match="DUPLICATE_OPEN_DEPENDENCY"):
        led.register_dependency("ev-t055-d2", "H-X", "H-Y", signer=signers["operator"])
    with pytest.raises(IntegrityError, match="CLOSING_NONEXISTENT_DEPENDENCY"):
        led.close_dependency(
            "ev-t055-c1", "H-Y", "H-Z", signer=signers["operator"], reason_code="DONE"
        )
    return _pass_result(
        "T-055",
        {"self_dep_rejected": True, "dup_dep_rejected": True, "missing_close_rejected": True},
        "Invariantes de grafo de dependências validados fail-closed.",
    )


def _run_t056(work: Path) -> AdversarialExecutionResult:
    """T-056: ARCHIVE bloqueado por investigação obrigatória aberta ou dependência pendente."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t056.json")
    led_path = str(work / "ledger_t056.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t056")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t056-ha", "H-A", "CREATE", "INIT", signer=signers["orchestrator"])
    led.transition("ev-t056-hb", "H-B", "CREATE", "INIT", signer=signers["orchestrator"])
    led.open_mandatory_inv("ev-t056-inv", "inv-t056", "H-A", signer=signers["operator"])
    with pytest.raises(IntegrityError, match="MANDATORY_INVESTIGATION_OPEN"):
        led.transition("ev-t056-arch1", "H-A", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
    led.close_mandatory_inv(
        "ev-t056-inv-c", "inv-t056", "H-A", signer=signers["operator"], reason_code="DONE"
    )
    led.register_dependency("ev-t056-dep", "H-A", "H-B", signer=signers["operator"])
    with pytest.raises(IntegrityError, match="PENDING_DEPENDENTS_BLOCK_ARCHIVE"):
        led.transition("ev-t056-arch2", "H-A", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
    with pytest.raises(IntegrityError, match="OPEN_UPSTREAM_DEPENDENCY_BLOCKS_ARCHIVE"):
        led.transition("ev-t056-arch3", "H-B", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
    return _pass_result(
        "T-056",
        {
            "inv_blocks_archive": True,
            "dependent_blocks_archive": True,
            "upstream_blocks_archive": True,
        },
        "Bloqueios de ARCHIVE por investigação e dependências confirmados.",
    )


def _run_t057(work: Path) -> AdversarialExecutionResult:
    """T-057: Continuidade de versão e transição de hipótese inválida falham fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t057.json")
    led_path = str(work / "ledger_t057.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t057")
    led = LedgerV0616(led_path, anc)
    with pytest.raises(IntegrityError, match="INVALID_TRANSITION"):
        led.transition("ev-t057-bad", "H-NEW", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
    led.transition("ev-t057-c", "H-NEW", "CREATE", "INIT", signer=signers["orchestrator"])
    with pytest.raises(IntegrityError, match="INVALID_TRANSITION"):
        led.transition("ev-t057-dup-c", "H-NEW", "CREATE", "INIT", signer=signers["orchestrator"])

    proj, _ = replay_v0616(led_path, ts)
    sv = {
        "hypothesis_id": "H-NEW",
        "state_version": 5,
        "episode_id": "H-NEW-ep1",
        "epistemic_status": "ACTIVE",
        "policy_version": POLICY_VERSION,
        "previous_state_digest": proj.versions[("H-NEW", 1)]["state_digest"],
        "evidence_ids": [],
    }
    sv["state_digest"] = sha256_json(sv)
    ev_gap = sign_and_finalize_event(
        {
            "event_id": "ev-t057-gap",
            "event_kind": "HYPOTHESIS_TRANSITION",
            "policy_version": POLICY_VERSION,
            "hypothesis_id": "H-NEW",
            "episode_id": "H-NEW-ep1",
            "from_state_version": 1,
            "to_state_version": 5,
            "to_state_digest": sv["state_digest"],
            "state_version_record": sv,
            "transition_type": "UPDATE_EVIDENCE",
            "reason_code": "SNAP",
            "receipt_id": None,
            "receipt_digest": None,
            "evidence_ids": [],
        },
        proj.head_digest(),
        signers["orchestrator"],
    )
    with pytest.raises(IntegrityError, match="VERSION_CONTINUITY_VIOLATION"):
        apply_event_semantic(proj, ev_gap, proj.head_digest(), ts)
    return _pass_result(
        "T-057",
        {"invalid_transitions_rejected": True, "version_gap_rejected": True},
        "Continuidade de versão e máquina de transições de hipótese validadas.",
    )


def _run_t058(work: Path) -> AdversarialExecutionResult:
    """T-058: RESOLVE sem recibo válido/atual e recibo indevido em não-RESOLVE falham fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t058.json")
    led_path = str(work / "ledger_t058.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t058")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t058-c", "H-T058", "CREATE", "INIT", signer=signers["orchestrator"])
    with pytest.raises(IntegrityError, match="INVALID_OR_STALE_RECEIPT"):
        led.transition(
            "ev-t058-res-none",
            "H-T058",
            "RESOLVE",
            "DONE",
            signer=signers["m4_gate"],
            receipt_id=None,
        )
    led.register_evidence(
        "e-t058-1", "H-T058", "SUPPORT", "sup", signer=signers["observer"], event_id="ev-t058-r1"
    )
    led.adjudicate_evidence(
        "ev-t058-a1", "e-t058-1", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    led.transition(
        "ev-t058-u1", "H-T058", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"]
    )
    rc_stale = led.issue_m4_receipt(
        "rc-t058-stale", "H-T058", signer=signers["m4_gate"], event_id="ev-t058-rc1"
    )
    # Nova evidência torna rc_stale obsoleto
    led.register_evidence(
        "e-t058-2", "H-T058", "NEUTRAL", "neu", signer=signers["observer"], event_id="ev-t058-r2"
    )
    with pytest.raises(IntegrityError, match="INVALID_OR_STALE_RECEIPT"):
        led.transition(
            "ev-t058-res-stale",
            "H-T058",
            "RESOLVE",
            "DONE",
            signer=signers["m4_gate"],
            receipt_id=rc_stale["receipt_id"],
        )
    with pytest.raises(IntegrityError, match="UNEXPECTED_RECEIPT_ON_NON_RESOLVE"):
        led.transition(
            "ev-t058-upd-rc",
            "H-T058",
            "UPDATE_EVIDENCE",
            "SNAP",
            signer=signers["orchestrator"],
            receipt_id=rc_stale["receipt_id"],
        )
    return _pass_result(
        "T-058",
        {
            "missing_receipt_rejected": True,
            "stale_receipt_rejected": True,
            "unexpected_receipt_rejected": True,
        },
        "Vínculo estrito entre RESOLVE e recibo M4 vigente confirmado.",
    )


def _run_t059(work: Path) -> AdversarialExecutionResult:
    """T-059: reason_code inválido e abertura duplicada de investigação obrigatória falham fechado."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t059.json")
    led_path = str(work / "ledger_t059.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t059")
    led = LedgerV0616(led_path, anc)
    with pytest.raises(IntegrityError, match="INVALID_REASON_CODE"):
        led.transition(
            "ev-t059-bad-rc", "H-T059", "CREATE", "FORGED_REASON", signer=signers["orchestrator"]
        )
    led.open_mandatory_inv("ev-t059-inv1", "inv-dup-t059", "H-T059", signer=signers["operator"])
    with pytest.raises(IntegrityError, match="INVESTIGATION_ALREADY_OPEN"):
        led.open_mandatory_inv("ev-t059-inv2", "inv-dup-t059", "H-T059", signer=signers["operator"])
    return _pass_result(
        "T-059",
        {"invalid_reason_rejected": True, "duplicate_investigation_rejected": True},
        "reason_code fechado e unicidade de investigação aberta validados.",
    )


def _run_t060(work: Path) -> AdversarialExecutionResult:
    """T-060: Ciclo completo ARCHIVE->REACTIVATE e RESOLVE->REOPEN preserva sequência de episódios."""
    signers, ts = _make_real_pki()
    _, anc = _make_anchor(work, signers, ts, filename="anchor_t060.json")
    led_path = str(work / "ledger_t060.jsonl")
    register_new_ledger(led_path, anc, ledger_id="led-t060")
    led = LedgerV0616(led_path, anc)
    led.transition("ev-t060-1", "H-T060", "CREATE", "INIT", signer=signers["orchestrator"])
    led.transition("ev-t060-2", "H-T060", "ARCHIVE", "PRUNE", signer=signers["orchestrator"])
    led.transition(
        "ev-t060-3",
        "H-T060",
        "REACTIVATE",
        "REACTIVATE_NEW_EVIDENCE",
        signer=signers["orchestrator"],
    )
    led.register_evidence(
        "e-t060", "H-T060", "SUPPORT", "real-data", signer=signers["observer"], event_id="ev-t060-4"
    )
    led.adjudicate_evidence(
        "ev-t060-5", "e-t060", "QUALIFIED", "ACCEPTED", signer=signers["adjudicator"]
    )
    led.transition("ev-t060-6", "H-T060", "UPDATE_EVIDENCE", "SNAP", signer=signers["orchestrator"])
    rc = led.issue_m4_receipt("rc-t060", "H-T060", signer=signers["m4_gate"], event_id="ev-t060-7")
    led.transition(
        "ev-t060-8",
        "H-T060",
        "RESOLVE",
        "DONE",
        signer=signers["m4_gate"],
        receipt_id=rc["receipt_id"],
    )
    led.transition(
        "ev-t060-9", "H-T060", "REOPEN", "REOPEN_CHALLENGE", signer=signers["orchestrator"]
    )

    proj, _ = replay_v0616(led_path, ts)
    assert proj.ep_counter["H-T060"] == 3
    assert proj.versions[("H-T060", proj.latest_version["H-T060"])]["episode_id"] == "H-T060-ep3"
    return _pass_result(
        "T-060",
        {"final_episode": "H-T060-ep3", "latest_version": proj.latest_version["H-T060"]},
        "Ciclo completo CREATE->ARCHIVE->REACTIVATE->RESOLVE->REOPEN verificado.",
    )


_SCENARIO_RUNNERS: dict[str, Callable[[Path], AdversarialExecutionResult]] = {
    "T-001": _run_t001,
    "T-002": _run_t002,
    "T-003": _run_t003,
    "T-004": _run_t004,
    "T-005": _run_t005,
    "T-006": _run_t006,
    "T-007": _run_t007,
    "T-008": _run_t008,
    "T-009": _run_t009,
    "T-010": _run_t010,
    "T-011": _run_t011,
    "T-012": _run_t012,
    "T-013": _run_t013,
    "T-014": _run_t014,
    "T-015": _run_t015,
    "T-016": _run_t016,
    "T-017": _run_t017,
    "T-018": _run_t018,
    "T-019": _run_t019,
    "T-020": _run_t020,
    "T-021": _run_t021,
    "T-022": _run_t022,
    "T-023": _run_t023,
    "T-024": _run_t024,
    "T-025": _run_t025,
    "T-026": _run_t026,
    "T-027": _run_t027,
    "T-028": _run_t028,
    "T-029": _run_t029,
    "T-030": _run_t030,
    "T-031": _run_t031,
    "T-032": _run_t032,
    "T-033": _run_t033,
    "T-034": _run_t034,
    "T-035": _run_t035,
    "T-036": _run_t036,
    "T-037": _run_t037,
    "T-038": _run_t038,
    "T-039": _run_t039,
    "T-040": _run_t040,
    "T-041": _run_t041,
    "T-042": _run_t042,
    "T-043": _run_t043,
    "T-044": _run_t044,
    "T-045": _run_t045,
    "T-046": _run_t046,
    "T-047": _run_t047,
    "T-048": _run_t048,
    "T-049": _run_t049,
    "T-050": _run_t050,
    "T-051": _run_t051,
    "T-052": _run_t052,
    "T-053": _run_t053,
    "T-054": _run_t054,
    "T-055": _run_t055,
    "T-056": _run_t056,
    "T-057": _run_t057,
    "T-058": _run_t058,
    "T-059": _run_t059,
    "T-060": _run_t060,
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
# Guardrail #1: Testes consumidores anti-gaming e execução real do Lote 1 (69/115)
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
    assert len(SUITE_I_CORE_BATCH_IDS) == 69
    assert len(SUITE_I_EXT_BATCH_IDS) == 46
    assert set(SUITE_I_CORE_BATCH_IDS).isdisjoint(set(SUITE_I_EXT_BATCH_IDS))
    assert (
        tuple(sorted(set(SUITE_I_CORE_BATCH_IDS) | set(SUITE_I_EXT_BATCH_IDS)))
        == ADVERSARIAL_CATALOG_IDS
    )
    assert set(SUITE_I_CORE_BATCH_IDS).issubset(set(SUITE_I_IMPLEMENTED_IDS))
    assert sum(len(ids) for ids in SUITE_I_DOMAIN_IDS.values()) == 115
    assert (
        validate_scenario_dispatch_table(_SCENARIO_RUNNERS, expected_ids=SUITE_I_CORE_BATCH_IDS)
        == SUITE_I_CORE_BATCH_IDS
    )
    with pytest.raises(IntegrityError, match="ADVERSARIAL_DISPATCH_TABLE_MISMATCH"):
        validate_scenario_dispatch_table({"T-001": _run_t001}, expected_ids=SUITE_I_CORE_BATCH_IDS)
    with pytest.raises(IntegrityError, match="ADVERSARIAL_DISPATCH_ENTRY_NOT_CALLABLE"):
        validate_scenario_dispatch_table({"T-001": "nao-chamavel"})  # type: ignore[dict-item]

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


@pytest.mark.parametrize("test_id", SUITE_I_CORE_BATCH_IDS)
def test_suite_i_individual_real_scenario(test_id: str, tmp_path: Path) -> None:
    """Executa isoladamente cada um dos 69 cenários experimentais reais do Lote 1."""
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
    """Guardrail #1: executa os 69 cenários reais do Lote 1 e prova 69/115 (60,0%) + 46 NOT_STARTED."""
    assert (
        validate_scenario_dispatch_table(_SCENARIO_RUNNERS, expected_ids=SUITE_I_CORE_BATCH_IDS)
        == SUITE_I_CORE_BATCH_IDS
    )

    results: list[AdversarialExecutionResult] = []
    for test_id in SUITE_I_CORE_BATCH_IDS:
        work = tmp_path / f"suite_{test_id.lower()}"
        work.mkdir(parents=True, exist_ok=True)
        results.append(_SCENARIO_RUNNERS[test_id](work))

    report = evaluate_adversarial_coverage(results)
    report_repeat = evaluate_adversarial_coverage(results)

    assert report.total_catalog_cases == 115
    assert report.executed_real_count == 69
    assert report.tested_pass_count == 69
    assert report.tested_fail_count == 0
    assert report.blocked_count == 0
    assert report.not_started_count == 46
    assert report.priority_total_count == 12
    assert report.priority_pass_count == 12
    assert report.coverage_ratio == 0.6
    assert report.passed_ids == SUITE_I_CORE_BATCH_IDS
    assert set(PRIORITY_SUITE_I_IDS).issubset(set(report.passed_ids))
    assert set(COMPLEMENTARY_BOUNDARY_IDS).issubset(set(report.passed_ids))
    assert len(report.not_started_ids) == 46
    assert all(
        report.results_by_id[tid] is AdversarialTestState.NOT_STARTED
        for tid in report.not_started_ids
    )
    assert report.report_sha256 == report_repeat.report_sha256
    serialized = report.to_dict()
    assert serialized["tested_pass_count"] == 69
    assert serialized["not_started_count"] == 46
    assert "AGI_NOT_DEMONSTRATED" in serialized["epistemic_boundary"]


def test_adversarial_coverage_report_from_dict_rejects_tampering() -> None:
    """Guardrail #1: AdversarialCoverageReport.from_dict() e __post_init__() rejeitam qualquer adulteração."""
    sample_results = [
        AdversarialExecutionResult(
            test_id=tid,
            state=AdversarialTestState.TESTED_PASS,
            executed_real=True,
            used_mocks=False,
            evidence_sha256=sha256_json({"tamper_suite": tid}),
        )
        for tid in PRIORITY_SUITE_I_IDS
    ]
    report = evaluate_adversarial_coverage(sample_results)
    serialized = report.to_dict()

    # Round-trip canônico válido preserva igualdade e digest determinístico
    restored = AdversarialCoverageReport.from_dict(serialized)
    assert restored == report
    assert restored.compute_report_sha256() == report.report_sha256

    # Tipo inválido na raiz falha fechado
    with pytest.raises(IntegrityError, match="ADVERSARIAL_COVERAGE_REPORT_MUST_BE_DICT"):
        AdversarialCoverageReport.from_dict(["not", "a", "dict"])  # type: ignore[arg-type]

    # 1. Adulteração de results_by_id contra tuplas (Probe 3a) -> ADVERSARIAL_TUPLES_MISMATCH
    tampered_results = copy.deepcopy(serialized)
    tampered_results["results_by_id"] = {
        tid: AdversarialTestState.NOT_STARTED.value for tid in ADVERSARIAL_CATALOG_IDS
    }
    with pytest.raises(IntegrityError, match=catalog_mod.ADVERSARIAL_TUPLES_MISMATCH):
        AdversarialCoverageReport.from_dict(tampered_results)

    # 2. Adulteração da ordem canônica de passed_ids -> ADVERSARIAL_TUPLES_MISMATCH
    tampered_order = copy.deepcopy(serialized)
    tampered_order["passed_ids"] = list(reversed(tampered_order["passed_ids"]))
    with pytest.raises(IntegrityError, match=catalog_mod.ADVERSARIAL_TUPLES_MISMATCH):
        AdversarialCoverageReport.from_dict(tampered_order)

    # 3. Adulteração de priority_pass_count -> ADVERSARIAL_PRIORITY_PASS_MISMATCH
    tampered_priority = copy.deepcopy(serialized)
    tampered_priority["priority_pass_count"] = 11
    with pytest.raises(IntegrityError, match=catalog_mod.ADVERSARIAL_PRIORITY_PASS_MISMATCH):
        AdversarialCoverageReport.from_dict(tampered_priority)

    # 4. Adulteração de coverage_ratio -> ADVERSARIAL_COVERAGE_RATIO_MISMATCH
    tampered_ratio = copy.deepcopy(serialized)
    tampered_ratio["coverage_ratio"] = 0.999999
    with pytest.raises(IntegrityError, match=catalog_mod.ADVERSARIAL_COVERAGE_RATIO_MISMATCH):
        AdversarialCoverageReport.from_dict(tampered_ratio)

    # 5. Adulteração de report_sha256 -> ADVERSARIAL_REPORT_SHA256_MISMATCH
    tampered_sha = copy.deepcopy(serialized)
    tampered_sha["report_sha256"] = "0" * 64
    with pytest.raises(IntegrityError, match=catalog_mod.ADVERSARIAL_REPORT_SHA256_MISMATCH):
        AdversarialCoverageReport.from_dict(tampered_sha)

    # 6. Construção direta também falha fechado para report_sha256 adulterado
    with pytest.raises(IntegrityError, match=catalog_mod.ADVERSARIAL_REPORT_SHA256_MISMATCH):
        AdversarialCoverageReport(
            total_catalog_cases=report.total_catalog_cases,
            executed_real_count=report.executed_real_count,
            tested_pass_count=report.tested_pass_count,
            tested_fail_count=report.tested_fail_count,
            blocked_count=report.blocked_count,
            not_started_count=report.not_started_count,
            priority_total_count=report.priority_total_count,
            priority_pass_count=report.priority_pass_count,
            results_by_id=dict(report.results_by_id),
            passed_ids=report.passed_ids,
            failed_ids=report.failed_ids,
            blocked_ids=report.blocked_ids,
            not_started_ids=report.not_started_ids,
            coverage_ratio=report.coverage_ratio,
            report_sha256="f" * 64,
            epistemic_boundary=report.epistemic_boundary,
        )
