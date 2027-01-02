#!/usr/bin/env python3
"""Suíte consumidora dos benchmarks/anti-DoS ``K1–K24`` e coletor nativo ``J1–J12``.

Valida sem mocks de autoridade, trava ou persistência:
  - Contratos ``BenchmarkK1K24Report`` e ``PlatformNativeProbeResult`` com digest
    ``SHA-256`` determinístico e recusa de adulteração.
  - Bateria reproduzível ``K1–K24``: complexidade amortizada sob ``rotate_segment()``,
    rejeição fail-closed de ``DEFAULT_MAX_JSON_BYTES`` / ``DEFAULT_MAX_JSON_DEPTH``,
    escalabilidade linear ``O(G + E)`` de ``evaluate_homologation_matrix()`` e
    detecção/recusa negativa de regressão quadrática ``O(N²)``.
  - Coletor CLI ``collect_native_platform_j_evidence()`` (``J1–J12``): emissão de
    ``PlatformDurabilityEvidence`` + ``SignedPlatformAttestation`` (Ed25519) nas 4
    plataformas suportadas (``ext4``, ``xfs``, ``apfs``, ``ntfs``) e recusa fail-closed
    (``BLOCKED`` / ``NOT_ESTABLISHED``) para ``overlay``, ``tmpfs``, ``nfs``, ``smb`` e
    filesystems desconhecidos, bloqueando promoção ``G9`` e ``G12``.
  - Compatibilidade integral com ``python -O`` (zero ``assert`` em código de produção).
"""

from __future__ import annotations

import ast
import inspect
import os
from pathlib import Path
from typing import Literal

import pytest
from arkhe_runtime.ledger_v0616 import (
    BENCHMARK_K1_K24_IDS,
    G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION,
    PLATFORM_J1_J12_IDS,
    SUPPORTED_G9_REAL_FILESYSTEMS,
    AuthorityTrustStore,
    BenchmarkCaseMetric,
    BenchmarkK1K24Report,
    IntegrityError,
    PlatformCheckJResult,
    PlatformDurabilityEvidence,
    PlatformNativeCollectorProtocol,
    PlatformNativeProbeResult,
    PrincipalSigner,
    classify_g9_filesystem,
    collect_native_platform_j_evidence,
    detect_native_filesystem_type,
    detect_quadratic_regression,
    run_benchmarks_k1_k24,
    sha256_json,
    sign_g12_approval,
    sign_platform_attestation,
    strict_json_loads,
    validate_cli_fs_type_override,
    verify_platform_attestation,
    verify_v0617_sha256_manifest,
)
from arkhe_runtime.ledger_v0616 import benchmarks_and_platform_j as bp_mod
from arkhe_runtime.ledger_v0616 import homologation as hom_mod
from arkhe_runtime.ledger_v0616.homologation import (
    AGI_STATUS_NOT_DEMONSTRATED,
    GATE_CATALOG,
    PREREQUISITE_GATE_IDS,
    ChecklistItemState,
    EvidenceRecord,
    G12ApprovalRecord,
    GateId,
    evaluate_homologation_matrix,
)

_COMMIT_SHA = "531cc45cb1234567890abcdef1234567890abcdef"


def _make_attestation_signer_and_trust_store() -> tuple[PrincipalSigner, AuthorityTrustStore]:
    signer = PrincipalSigner.generate("platform-j-m4-gate-v0617", "m4_gate")
    ts = AuthorityTrustStore()
    ts.register_principal(
        principal_id=signer.principal_id,
        public_key_hex=signer.public_key_hex(),
        roles=[signer.role],
        active=True,
    )
    return signer, ts


def _register_g12_approver(ts: AuthorityTrustStore) -> PrincipalSigner:
    approver = PrincipalSigner.generate("revisora-independente-g12", "recovery_approver")
    ts.register_principal(
        principal_id=approver.principal_id,
        public_key_hex=approver.public_key_hex(),
        roles=[approver.role],
        active=True,
    )
    return approver


def _signed_g9_four(signer: PrincipalSigner) -> list[PlatformDurabilityEvidence]:
    out: list[PlatformDurabilityEvidence] = []
    for plat in ("linux_ext4", "linux_xfs", "macos_apfs", "windows_ntfs"):
        art_sha = sha256_json({"g9": plat})
        att = sign_platform_attestation(
            os_name="nt" if plat == "windows_ntfs" else "posix",
            platform_info=f"Runner-{plat}",
            commit_sha=_COMMIT_SHA,
            executed=True,
            passed=True,
            lock_probe_sha256=art_sha,
            signer=signer,
        )
        out.append(
            PlatformDurabilityEvidence(
                platform_id=plat,
                state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=art_sha,
                commit_sha=_COMMIT_SHA,
                verifier_id="runner-g9",
                signed_attestation=att,
            )
        )
    return out


def _make_passing_prereq_evidence_except(
    *,
    g11_override: EvidenceRecord | None = None,
) -> list[EvidenceRecord]:
    out: list[EvidenceRecord] = []
    for gid in PREREQUISITE_GATE_IDS:
        if gid is GateId.G11 and g11_override is not None:
            out.append(g11_override)
            continue
        desc = GATE_CATALOG[gid]
        out.append(
            EvidenceRecord(
                evidence_id=f"ev-{gid.value.lower()}-ok",
                gate_id=gid,
                claimed_state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=sha256_json({"gate": gid.value}),
                artifact_path=f"artifacts/{gid.value.lower()}.json",
                commit_sha=_COMMIT_SHA,
                verifier_id="verificador-independente",
                command=f"pytest -k {gid.value.lower()}",
                summary=f"Evidência verificada de {gid.value}.",
                checklist_id=desc.checklist_id,
                manifest_ids=desc.manifest_ids,
            )
        )
    return out


def _independent_g12_approval(signer: PrincipalSigner | None = None) -> G12ApprovalRecord:
    if signer is not None:
        return sign_g12_approval(
            author_id="autora-engenharia",
            executor_id="executor-ci",
            scope_statement="Escopo restrito aos 4 filesystems locais; AGI=NOT_DEMONSTRATED.",
            artifact_sha256=sha256_json({"approval": "g12"}),
            commit_sha=_COMMIT_SHA,
            signer=signer,
            approved_for_freeze=True,
        )
    return G12ApprovalRecord(
        author_id="autora-engenharia",
        executor_id="executor-ci",
        approver_id="revisora-independente-g12",
        scope_statement="Escopo restrito aos 4 filesystems locais; AGI=NOT_DEMONSTRATED.",
        artifact_sha256=sha256_json({"approval": "g12"}),
        commit_sha=_COMMIT_SHA,
        approved_for_freeze=True,
    )


# ---------------------------------------------------------------------------
# 1. Contratos K1–K24 e J1–J12: determinismo SHA-256 e invariantes fail-closed
# ---------------------------------------------------------------------------


def test_collector_conforms_to_runtime_checkable_protocol() -> None:
    """Verifica conformidade estrutural de ``collect_native_platform_j_evidence`` ao protocolo."""
    assert isinstance(collect_native_platform_j_evidence, PlatformNativeCollectorProtocol)


def test_benchmark_report_rejects_forged_sha256_and_quadratic_all_passed() -> None:
    """Contrato ``BenchmarkK1K24Report`` rejeita digest forjado e ``all_passed=True`` com regressão quadrática."""
    passing_cases = tuple(
        BenchmarkCaseMetric(
            case_id=cid,
            category=(
                "SEGMENT_ROTATION"
                if idx < 8
                else ("JSON_DOS_LIMITS" if idx < 16 else "HOMOLOGATION_SCALABILITY")
            ),
            passed=True,
            measured_value=1.0,
            threshold_value=2.0,
            unit="ratio",
            detail="caso sintético válido",
        )
        for idx, cid in enumerate(BENCHMARK_K1_K24_IDS)
    )
    report_a = BenchmarkK1K24Report.build(
        cases=passing_cases,
        quadratic_regression_detected=False,
        commit_sha=_COMMIT_SHA,
        verifier_id="verificador-k",
    )
    report_b = BenchmarkK1K24Report.build(
        cases=list(reversed(passing_cases)),
        quadratic_regression_detected=False,
        commit_sha=_COMMIT_SHA,
        verifier_id="verificador-k",
    )
    assert report_a.report_sha256 == report_b.report_sha256
    assert report_a.agi_status == AGI_STATUS_NOT_DEMONSTRATED

    with pytest.raises(IntegrityError, match="BENCHMARK_REPORT_SHA256_MISMATCH"):
        BenchmarkK1K24Report(
            cases=report_a.cases,
            all_passed=True,
            quadratic_regression_detected=False,
            commit_sha=_COMMIT_SHA,
            verifier_id="verificador-k",
            report_sha256="0" * 64,
        )

    with pytest.raises(IntegrityError, match="BENCHMARK_ALL_PASSED_MISMATCH"):
        BenchmarkK1K24Report(
            cases=report_a.cases,
            all_passed=True,
            quadratic_regression_detected=True,
            commit_sha=_COMMIT_SHA,
            verifier_id="verificador-k",
            report_sha256=report_a.report_sha256,
        )


@pytest.mark.parametrize(
    "blocked_fs",
    ["overlay", "overlayfs", "tmpfs", "ramfs", "nfs", "nfs4", "smb", "smb2", "cifs", "unknown"],
)
def test_platform_probe_contract_refuses_g9_promotion_on_non_supported_fs(
    blocked_fs: str,
) -> None:
    """Contrato ``PlatformNativeProbeResult`` proíbe promoção ``G9`` fora de ext4/xfs/apfs/ntfs."""
    all_j_pass = tuple(
        PlatformCheckJResult(
            check_id=cid,
            title=f"Item {cid}",
            state=ChecklistItemState.TESTED_PASS,
            detail="ok",
        )
        for cid in PLATFORM_J1_J12_IDS
    )
    with pytest.raises(IntegrityError, match="G9_PROMOTION_FORBIDDEN_FOR_FILESYSTEM"):
        PlatformNativeProbeResult(
            os_name="posix",
            platform_info="Linux-test",
            detected_filesystem=blocked_fs,
            target_platform_id=None,
            g9_promotable=True,
            effective_state=ChecklistItemState.TESTED_PASS,
            j1_j12_results=all_j_pass,
            commit_sha=_COMMIT_SHA,
            verifier_id="verificador-j",
            probe_sha256="a" * 64,
        )


# ---------------------------------------------------------------------------
# 2. Bateria K1–K24 em disco real + teste consumidor negativo de regressão quadrática
# ---------------------------------------------------------------------------


def test_benchmarks_k1_k24_full_battery_passes_on_real_disk_and_feeds_g11(
    tmp_path: Path,
) -> None:
    """Executa integralmente ``K1–K24`` em disco real e valida integração no gate ``G11``."""
    report = run_benchmarks_k1_k24(
        str(tmp_path / "bench_k1_k24"),
        commit_sha=_COMMIT_SHA,
        verifier_id="ci-k1-k24-runner",
    )
    assert len(report.cases) == 24
    assert tuple(c.case_id for c in report.cases) == BENCHMARK_K1_K24_IDS
    assert report.quadratic_regression_detected is False
    assert report.all_passed is True
    assert report.agi_status == AGI_STATUS_NOT_DEMONSTRATED
    assert report.report_sha256 == sha256_json(report.unsigned_payload_dict())

    g11_rec = report.to_g11_evidence_record()
    assert g11_rec.gate_id is GateId.G11
    assert g11_rec.claimed_state is ChecklistItemState.TESTED_PASS
    assert g11_rec.artifact_sha256 == report.report_sha256

    signer, ts = _make_attestation_signer_and_trust_store()
    approver = _register_g12_approver(ts)
    hom_report = evaluate_homologation_matrix(
        _make_passing_prereq_evidence_except(g11_override=g11_rec),
        g9_platforms=_signed_g9_four(signer),
        g12_approval=_independent_g12_approval(approver),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert hom_report.gates[GateId.G11].state is ChecklistItemState.TESTED_PASS
    assert hom_report.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED


def test_quadratic_regression_consumer_negative_fails_k1_k24_and_blocks_g11_g12() -> None:
    """Teste consumidor negativo: regressão quadrática ``O(N²)`` dispara fail-closed e bloqueia ``G11``/``G12``."""
    linear_detected, linear_ratio = detect_quadratic_regression(
        (100, 200, 400),
        (0.010, 0.020, 0.041),
    )
    assert linear_detected is False
    assert linear_ratio < 1.5

    quad_detected, quad_ratio = detect_quadratic_regression(
        (100, 200, 400),
        (0.010, 0.040, 0.162),
    )
    assert quad_detected is True
    assert quad_ratio >= 3.5

    cases = [
        BenchmarkCaseMetric(
            case_id=cid,
            category=(
                "SEGMENT_ROTATION"
                if idx < 8
                else ("JSON_DOS_LIMITS" if idx < 16 else "HOMOLOGATION_SCALABILITY")
            ),
            passed=(cid != "K19"),
            measured_value=quad_ratio if cid == "K19" else 1.0,
            threshold_value=2.8,
            unit="ratio",
            detail="Regressão quadrática simulada em K19." if cid == "K19" else "ok",
        )
        for idx, cid in enumerate(BENCHMARK_K1_K24_IDS)
    ]
    failed_report = BenchmarkK1K24Report.build(
        cases=cases,
        quadratic_regression_detected=quad_detected,
        commit_sha=_COMMIT_SHA,
        verifier_id="ci-quadratic-guard",
    )
    assert failed_report.quadratic_regression_detected is True
    assert failed_report.all_passed is False

    g11_fail_rec = failed_report.to_g11_evidence_record()
    assert g11_fail_rec.claimed_state is ChecklistItemState.TESTED_FAIL

    hom_report = evaluate_homologation_matrix(
        _make_passing_prereq_evidence_except(g11_override=g11_fail_rec),
        g9_platforms=[
            PlatformDurabilityEvidence(
                platform_id=plat,
                state=ChecklistItemState.TESTED_PASS,
                artifact_sha256=sha256_json({"g9": plat}),
                commit_sha=_COMMIT_SHA,
                verifier_id="runner-g9",
            )
            for plat in ("linux_ext4", "linux_xfs", "macos_apfs", "windows_ntfs")
        ],
        g12_approval=_independent_g12_approval(),
    )
    assert hom_report.gates[GateId.G11].state is ChecklistItemState.TESTED_FAIL
    assert hom_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
    assert hom_report.g12_homologated is False
    assert hom_report.frozen_allowed is False


# ---------------------------------------------------------------------------
# 3. Coletor nativo J1–J12: recusa negativa overlay/tmpfs/nfs/smb e promoção 4 FS
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("blocked_fs", "expected_state"),
    [
        ("overlay", ChecklistItemState.BLOCKED),
        ("overlayfs", ChecklistItemState.BLOCKED),
        ("tmpfs", ChecklistItemState.BLOCKED),
        ("nfs", ChecklistItemState.BLOCKED),
        ("nfs4", ChecklistItemState.BLOCKED),
        ("smb", ChecklistItemState.BLOCKED),
        ("cifs", ChecklistItemState.BLOCKED),
        ("btrfs", ChecklistItemState.NOT_ESTABLISHED),
    ],
)
def test_platform_j_collector_refuses_overlay_tmpfs_nfs_smb_and_blocks_g9(
    tmp_path: Path,
    blocked_fs: str,
    expected_state: ChecklistItemState,
) -> None:
    """Teste consumidor negativo: ``overlay``/``tmpfs``/``nfs``/``smb`` são recusados fail-closed para ``G9``."""
    signer, ts = _make_attestation_signer_and_trust_store()

    def _blocked_fs_detector(_p: str) -> str:
        return blocked_fs

    probe = collect_native_platform_j_evidence(
        str(tmp_path / f"probe_{blocked_fs}"),
        commit_sha=_COMMIT_SHA,
        verifier_id="ci-platform-j",
        signer=signer,
        trust_store=ts,
        fs_type_detector=_blocked_fs_detector,
    )

    assert probe.detected_filesystem == blocked_fs
    assert probe.target_platform_id is None
    assert probe.g9_promotable is False
    assert probe.effective_state is expected_state
    assert len(probe.j1_j12_results) == 12
    assert probe.blocking_reasons
    assert probe.durability_evidence is not None
    assert probe.durability_evidence.state is expected_state
    assert probe.signed_attestation is not None
    assert probe.signed_attestation.executed is True
    assert probe.signed_attestation.passed is False
    assert probe.signed_attestation.lock_probe_sha256 == probe.probe_sha256

    # Tentativa direta de promoção G9 com filesystem efêmero/rede também falha fechado
    forged_ev = PlatformDurabilityEvidence(
        platform_id=blocked_fs,
        state=ChecklistItemState.TESTED_PASS,
        artifact_sha256=probe.probe_sha256,
        commit_sha=_COMMIT_SHA,
        verifier_id="attacker",
    )
    hom_report = evaluate_homologation_matrix(
        _make_passing_prereq_evidence_except(),
        g9_platforms=[
            forged_ev,
            *(
                PlatformDurabilityEvidence(
                    platform_id=plat,
                    state=ChecklistItemState.TESTED_PASS,
                    artifact_sha256=sha256_json({"g9": plat}),
                    commit_sha=_COMMIT_SHA,
                    verifier_id="runner-g9",
                )
                for plat in ("linux_ext4", "linux_xfs", "macos_apfs", "windows_ntfs")
            ),
        ],
        g12_approval=_independent_g12_approval(),
    )
    if blocked_fs != "btrfs":
        assert hom_report.gates[GateId.G9].state is ChecklistItemState.BLOCKED
        assert hom_report.gates[GateId.G12].state is ChecklistItemState.BLOCKED
        assert hom_report.g12_homologated is False


def test_platform_j_collector_all_four_real_filesystems_promote_g9_and_verify_ed25519(
    tmp_path: Path,
) -> None:
    """Coleta nativa nas 4 plataformas reais (ext4/xfs/apfs/ntfs) emite atestação Ed25519 válida e fecha ``G9``."""
    signer, ts = _make_attestation_signer_and_trust_store()
    approver = _register_g12_approver(ts)
    durability_evidences: list[PlatformDurabilityEvidence] = []
    expected_os: Literal["posix", "nt"] = "nt" if os.name == "nt" else "posix"

    for real_fs in sorted(SUPPORTED_G9_REAL_FILESYSTEMS):
        target_plat, promotable, _ = classify_g9_filesystem(real_fs)
        assert promotable is True
        assert target_plat is not None

        def _real_fs_detector(_p: str, _fs: str = real_fs) -> str:
            return _fs

        probe = collect_native_platform_j_evidence(
            str(tmp_path / f"probe_{real_fs}"),
            commit_sha=_COMMIT_SHA,
            verifier_id=f"runner-{target_plat}",
            signer=signer,
            trust_store=ts,
            fs_type_detector=_real_fs_detector,
        )
        assert probe.g9_promotable is True
        assert probe.target_platform_id == target_plat
        assert probe.effective_state is ChecklistItemState.TESTED_PASS
        assert probe.probe_sha256 == sha256_json(probe.unsigned_payload_dict())
        assert probe.durability_evidence is not None
        assert probe.durability_evidence.platform_id == target_plat
        assert probe.durability_evidence.state is ChecklistItemState.TESTED_PASS
        assert probe.signed_attestation is not None
        assert probe.signed_attestation.passed is True
        verified = verify_platform_attestation(
            probe.signed_attestation,
            ts,
            expected_os_name=expected_os,
            expected_commit_sha=_COMMIT_SHA,
        )
        assert verified.lock_probe_sha256 == probe.probe_sha256
        plat_expected_os: Literal["posix", "nt"] = (
            "nt" if target_plat == "windows_ntfs" else "posix"
        )
        if probe.signed_attestation.os_name == plat_expected_os:
            durability_evidences.append(probe.durability_evidence)
        else:
            cross_os_att = sign_platform_attestation(
                os_name=plat_expected_os,
                platform_info=f"Runner-{target_plat}",
                commit_sha=_COMMIT_SHA,
                executed=True,
                passed=True,
                lock_probe_sha256=probe.probe_sha256,
                signer=signer,
            )
            durability_evidences.append(
                PlatformDurabilityEvidence(
                    platform_id=probe.durability_evidence.platform_id,
                    state=probe.durability_evidence.state,
                    artifact_sha256=probe.durability_evidence.artifact_sha256,
                    commit_sha=probe.durability_evidence.commit_sha,
                    verifier_id=probe.durability_evidence.verifier_id,
                    notes=probe.durability_evidence.notes,
                    signed_attestation=cross_os_att,
                )
            )

    hom_report = evaluate_homologation_matrix(
        _make_passing_prereq_evidence_except(),
        g9_platforms=durability_evidences,
        g12_approval=_independent_g12_approval(approver),
        trust_store=ts,
        expected_commit_sha=_COMMIT_SHA,
    )
    assert hom_report.gates[GateId.G9].state is ChecklistItemState.TESTED_PASS
    assert hom_report.gates[GateId.G12].state is ChecklistItemState.HOMOLOGATED
    assert hom_report.g12_homologated is True
    assert hom_report.agi_status == AGI_STATUS_NOT_DEMONSTRATED


# ---------------------------------------------------------------------------
# 4. CLI E2E + MANIFEST.sha256 + compatibilidade python -O (zero assert)
# ---------------------------------------------------------------------------


def test_cli_emits_verified_manifest_and_exits_nonzero_on_overlay(tmp_path: Path) -> None:
    """CLI emite JSON determinístico + ``MANIFEST.sha256`` via detecção nativa; casos injetados usam a API Python."""
    work_all = tmp_path / "work_all"
    out_all = tmp_path / "out_all"
    rc_all = bp_mod.main(
        [
            "--mode",
            "all",
            "--work-dir",
            str(work_all),
            "--output-dir",
            str(out_all),
            "--commit-sha",
            _COMMIT_SHA,
            "--sign-ephemeral",
        ]
    )
    native_fs = detect_native_filesystem_type(
        str(work_all / "platform_j1_j12" / "platform_j_probe")
    )
    _, expected_promotable, _ = classify_g9_filesystem(native_fs)
    assert rc_all == (0 if expected_promotable else 1)

    manifest_all = verify_v0617_sha256_manifest(str(out_all))
    assert "benchmarks_k1_k24_report.json" in manifest_all.verified_files
    assert "platform_j1_j12_probe.json" in manifest_all.verified_files
    bench_doc = strict_json_loads((out_all / "benchmarks_k1_k24_report.json").read_text("utf-8"))
    assert bench_doc["all_passed"] is True
    assert len(bench_doc["cases"]) == 24
    probe_doc = strict_json_loads((out_all / "platform_j1_j12_probe.json").read_text("utf-8"))
    assert "fs_override_used" not in probe_doc
    assert probe_doc["g9_promotable"] is expected_promotable
    assert probe_doc["signed_attestation"]["passed"] is expected_promotable

    signer, ts = _make_attestation_signer_and_trust_store()
    probe_ext4 = collect_native_platform_j_evidence(
        str(tmp_path / "api_ext4"),
        commit_sha=_COMMIT_SHA,
        verifier_id="arkhe-api-k1-k24-j1-j12",
        signer=signer,
        trust_store=ts,
        fs_type_detector=lambda _p: "ext4",
    )
    assert probe_ext4.g9_promotable is True
    assert probe_ext4.signed_attestation is not None
    assert probe_ext4.signed_attestation.passed is True

    probe_ov = collect_native_platform_j_evidence(
        str(tmp_path / "api_overlay"),
        commit_sha=_COMMIT_SHA,
        verifier_id="arkhe-api-k1-k24-j1-j12",
        signer=signer,
        trust_store=ts,
        fs_type_detector=lambda _p: "overlay",
    )
    assert probe_ov.g9_promotable is False
    assert probe_ov.effective_state is ChecklistItemState.BLOCKED
    assert probe_ov.signed_attestation is not None
    assert probe_ov.signed_attestation.passed is False


def test_cli_rejects_fs_type_override_argument(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """CLI rejeita fail-closed a flag removida ``--fs-type-override`` com código de erro do argparse."""
    out_dir = tmp_path / "out_rejected"
    with pytest.raises(SystemExit) as exc_info:
        bp_mod.main(
            [
                "--mode",
                "platform-j",
                "--work-dir",
                str(tmp_path / "work_rejected"),
                "--output-dir",
                str(out_dir),
                "--commit-sha",
                _COMMIT_SHA,
                "--fs-type-override",
                "ext4",
                "--sign-ephemeral",
            ]
        )
    assert exc_info.value.code == 2
    stderr = capsys.readouterr().err
    assert "--fs-type-override" in stderr
    assert not (out_dir / "platform_j1_j12_probe.json").exists()


def test_cli_fs_type_override_cannot_forge_g9_promotable_or_signed_attestation(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Guardrail #1: ``--fs-type-override`` e ``fs_override_used=True`` não podem forjar ``g9_promotable=True``."""
    for forbidden_fs in ("ext4", "xfs", "apfs", "ntfs", "EXT4", "btrfs", ""):
        with pytest.raises(IntegrityError, match=G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION):
            validate_cli_fs_type_override(forbidden_fs)

        out_dir = tmp_path / f"forged_{forbidden_fs or 'empty'}"
        with pytest.raises(SystemExit) as exc_info:
            bp_mod.main(
                [
                    "--mode",
                    "platform-j",
                    "--work-dir",
                    str(tmp_path / f"work_{forbidden_fs or 'empty'}"),
                    "--output-dir",
                    str(out_dir),
                    "--commit-sha",
                    _COMMIT_SHA,
                    "--fs-type-override",
                    forbidden_fs,
                    "--sign-ephemeral",
                ]
            )
        assert exc_info.value.code == 2
        captured = capsys.readouterr()
        assert "--fs-type-override" in captured.err
        assert not (out_dir / "platform_j1_j12_probe.json").exists()
        assert not (out_dir / "MANIFEST.sha256").exists()

    # Contrato PlatformNativeProbeResult também bloqueia promoção quando fs_override_used=True
    signer, ts = _make_attestation_signer_and_trust_store()
    all_j_pass = tuple(
        PlatformCheckJResult(
            check_id=cid,
            title=f"Item {cid}",
            state=ChecklistItemState.TESTED_PASS,
            detail="ok",
        )
        for cid in PLATFORM_J1_J12_IDS
    )
    with pytest.raises(IntegrityError, match=G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION):
        PlatformNativeProbeResult(
            os_name="posix",
            platform_info="Linux-test",
            detected_filesystem="ext4",
            target_platform_id="linux_ext4",
            g9_promotable=True,
            effective_state=ChecklistItemState.TESTED_PASS,
            j1_j12_results=all_j_pass,
            commit_sha=_COMMIT_SHA,
            verifier_id="verificador-j",
            probe_sha256="a" * 64,
            fs_override_used=True,
        )

    built_override = PlatformNativeProbeResult.build(
        os_name="posix",
        platform_info="Linux-test",
        detected_filesystem="ext4",
        j1_j12_results=all_j_pass,
        commit_sha=_COMMIT_SHA,
        verifier_id="verificador-j",
        signer=signer,
        fs_override_used=True,
    )
    assert built_override.fs_override_used is True
    assert built_override.g9_promotable is False
    assert built_override.effective_state is ChecklistItemState.BLOCKED
    assert built_override.signed_attestation is not None
    assert built_override.signed_attestation.passed is False
    assert G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION in built_override.blocking_reasons

    # Defesa em profundidade: collect_native_platform_j_evidence(..., fs_override_used=True) falha fechado
    for override_fs in ("ext4", "overlay", "tmpfs", "ramfs", "nfs", "smb", "cifs"):
        probe_neg = collect_native_platform_j_evidence(
            str(tmp_path / f"work_neg_{override_fs}"),
            commit_sha=_COMMIT_SHA,
            verifier_id="verificador-j-override",
            signer=signer,
            trust_store=ts,
            fs_type_detector=lambda _p, _fs=override_fs: _fs,
            fs_override_used=True,
        )
        assert probe_neg.g9_promotable is False
        assert probe_neg.effective_state is ChecklistItemState.BLOCKED
        assert probe_neg.signed_attestation is not None
        assert probe_neg.signed_attestation.passed is False
        assert probe_neg.fs_override_used is True
        assert G9_CLI_FS_OVERRIDE_FORBIDDEN_FOR_PROMOTION in probe_neg.blocking_reasons


def test_detect_native_filesystem_type_darwin_uses_df_posix_and_mount(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """No macOS (``darwin``), usa ``df -P`` + ``mount`` (nunca ``df -T``, que é filtro no BSD)."""
    import subprocess

    seen_cmds: list[list[str]] = []
    mount_table = (
        "/dev/disk3s1s1 on / (apfs, sealed, local, read-only, journaled)\n"
        "devfs on /dev (devfs, local, nobrowse)\n"
        "/dev/disk3s5 on /System/Volumes/Data (apfs, local, journaled, nobrowse, protect, root data)\n"
        "//runner@nas/My Share on /Volumes/My Share (smbfs, nodev, nosuid, mounted by runner)\n"
    )

    def _fake_run(
        cmd: list[str],
        *,
        check: bool = False,
        capture_output: bool = False,
        text: bool = False,
        timeout: float | None = None,
    ) -> subprocess.CompletedProcess[str]:
        del check, capture_output, text, timeout
        seen_cmds.append(list(cmd))
        assert "-T" not in cmd, "BSD df -T filtra por tipo e não imprime coluna de filesystem"
        if cmd[:2] == ["df", "-P"]:
            if "smb_case" in cmd[2]:
                stdout = (
                    "Filesystem 512-blocks Used Available Capacity Mounted on\n"
                    "//runner@nas/My Share 10000 5000 5000 50% /Volumes/My Share\n"
                )
            else:
                stdout = (
                    "Filesystem 512-blocks Used Available Capacity Mounted on\n"
                    "/dev/disk3s5 965595304 123456789 800000000 14% /System/Volumes/Data\n"
                )
            return subprocess.CompletedProcess(cmd, 0, stdout=stdout, stderr="")
        if cmd == ["mount"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=mount_table, stderr="")
        raise AssertionError(f"Comando inesperado: {cmd!r}")

    monkeypatch.setattr(bp_mod.sys, "platform", "darwin")
    monkeypatch.setattr(bp_mod.subprocess, "run", _fake_run)

    apfs_dir = tmp_path / "apfs_case"
    apfs_dir.mkdir()
    assert detect_native_filesystem_type(str(apfs_dir)) == "apfs"

    smb_dir = tmp_path / "smb_case"
    smb_dir.mkdir()
    assert detect_native_filesystem_type(str(smb_dir)) == "smbfs"
    assert any(cmd[:2] == ["df", "-P"] for cmd in seen_cmds)
    assert ["mount"] in seen_cmds


@pytest.mark.parametrize(
    ("raw_line", "expected"),
    [
        (
            "/dev/disk3s5 965595304 123456789 800000000 14% /System/Volumes/Data",
            ("/dev/disk3s5", "/System/Volumes/Data"),
        ),
        (
            "//runner@nas/My Share 10000 5000 5000 50% /Volumes/My Share",
            ("//runner@nas/My Share", "/Volumes/My Share"),
        ),
        (
            "//runner@nas/My  Share   10000 5000 5000 50%   /Volumes/My  Share",
            ("//runner@nas/My  Share", "/Volumes/My  Share"),
        ),
        (
            "map auto_home 0 0 0 - /System/Volumes/Data/home",
            ("map auto_home", "/System/Volumes/Data/home"),
        ),
        (
            "devfs 395 395 0 - /dev",
            ("devfs", "/dev"),
        ),
    ],
)
def test_parse_df_posix_line_accepts_canonical_spaces_and_virtual_capacity(
    raw_line: str,
    expected: tuple[str, str],
) -> None:
    """Parser determinístico ``df -P`` extrai ``(device, mount_point)`` com espaços e capacidade ``-``."""
    assert bp_mod._parse_df_posix_line(raw_line) == expected


@pytest.mark.parametrize(
    "invalid_line",
    [
        "",
        "   ",
        "Filesystem 512-blocks Used Available Capacity Mounted on",
        "/dev/disk3s5 965595304 123456789 800000000 14%",
        "/dev/disk3s5 965595304 123456789",
        "965595304 123456789 800000000 14% /",
        "965595304 123456789 800000000 14% /Volumes/My Share",
        "/dev/disk3s5 100 50 50 % /",
        "/dev/disk3s5 -1 50 50 50% /",
        "/dev/disk3s5 965595304 123456789 800000000 14% /System/Volumes/Data\n",
        "/dev/disk3s5 965595304 123456789 800000000 14% /System/Volumes/Data\n/evil",
        "/dev/disk3s5 965595304 123456789 800000000 14% /System/Volumes/Data\r",
        "//runner@nas/My Share\n10000 5000 5000 50% /Volumes/My Share",
    ],
)
def test_parse_df_posix_line_rejects_truncated_and_newline_lines_fail_closed(
    invalid_line: str,
) -> None:
    """Parser determinístico ``df -P`` rejeita fail-closed linhas truncadas ou com ``\\n``/``\\r``."""
    assert bp_mod._parse_df_posix_line(invalid_line) is None


def test_production_modules_contain_zero_assert_statements_for_python_dash_o() -> None:
    """Garante ausência total de ``assert`` em ``homologation.py`` e ``benchmarks_and_platform_j.py``."""
    for mod in (hom_mod, bp_mod):
        tree = ast.parse(inspect.getsource(mod))
        asserts = [node for node in ast.walk(tree) if isinstance(node, ast.Assert)]
        assert asserts == [], f"{mod.__name__} contém assert em código de produção: {asserts}"
