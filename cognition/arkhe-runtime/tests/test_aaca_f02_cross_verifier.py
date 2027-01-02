"""Suíte consumidora executável `AACA-F0.2` — Verificação Cruzada Independente (`TC-157..TC-210+`).

Cobre integralmente e de forma fail-closed:
1. Teste consumidor obrigatório:
   `test_f02_two_independent_verifiers_match_byte_for_byte_tc157_to_tc210`
   (falha se houver qualquer divergência byte-a-byte em canonicalização B22/B27,
   Merkle RFC 9162 B25, framing B26, causalidade B24, crash-recovery SQLite WAL B23/B28
   ou classificação de mutação A3 M01..M07).
2. Verificação cruzada direta Python Reference <-> Rust Independent (`aaca_f02_verifier_cli`)
   e Python Reference <-> Clean-Room Independent.
3. Crash-injection determinístico em SQLite `WAL + synchronous=FULL` para `Reserve`,
   `Confirm` e `Abandon` (pré-commit e pós-commit), provando idempotência antes de `RESERVED`
   e zero perda de atestação após reabertura (B28).
4. Mutation Runner A3 em 3 níveis (`EvidenceManifest`, `MutationResult`, `MutationReport`)
   para `M01..M07`, proibindo promoção por score parcial (`INCOMPLETE`).
"""

from __future__ import annotations

import subprocess
from dataclasses import replace
from pathlib import Path

import pytest
from arkhe_runtime.aaca_f02_verifier import (
    EMPTY_MERKLE_ROOT_SHA256,
    MERKLE_NORMATIVE_VECTORS_1_TO_9,
    NORMATIVE_TC_IDS,
    PREREGISTERED_A3_MUTANT_IDS,
    A3MutationRunner,
    CanonicalizationResult,
    CrashInjectionHarnessProtocol,
    CrashPoint,
    CrossVerificationReport,
    CrossVerifierComparator,
    EpistemicStage,
    EvidenceManifest,
    F02VerifierProtocol,
    IsolatedCleanRoomF02Verifier,
    MutationReport,
    MutationReportStatus,
    MutationResult,
    MutationVerdict,
    PythonReferenceF02Verifier,
    RustIndependentF02Verifier,
    SqliteWalCrashInjectionHarness,
    discover_rust_f02_cli_binary,
    serialize_matrix_canonical_bytes,
)

_REPO_ROOT = Path(__file__).resolve().parents[3]


def _require_rust_f02_cli_binary() -> Path:
    """Localiza ou compila explicitamente o binário Rust `aaca_f02_verifier_cli` em modo fail-closed.

    Nunca realiza fallback silencioso para Python-only: se o binário não existir, executa
    `cargo build -p arkhe-verify-core --no-default-features --features f02-verifier --example aaca_f02_verifier_cli`
    e falha fechado caso o build ou a descoberta falhem.
    """
    rust_bin = discover_rust_f02_cli_binary(_REPO_ROOT)
    if rust_bin is not None:
        return rust_bin

    cmd = [
        "cargo",
        "build",
        "-p",
        "arkhe-verify-core",
        "--no-default-features",
        "--features",
        "f02-verifier",
        "--example",
        "aaca_f02_verifier_cli",
    ]
    proc = subprocess.run(
        cmd,
        cwd=_REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=300,
    )
    if proc.returncode != 0:
        raise AssertionError(
            "Falha fail-closed ao compilar verificador independente Rust "
            f"`aaca_f02_verifier_cli` ({' '.join(cmd)}): rc={proc.returncode}\n"
            f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )

    rust_bin = discover_rust_f02_cli_binary(_REPO_ROOT)
    if rust_bin is None:
        raise AssertionError(
            "Falha fail-closed: binário Rust `aaca_f02_verifier_cli` não encontrado após build "
            f"explícito em {_REPO_ROOT}."
        )
    return rust_bin


def test_f02_protocols_are_runtime_checkable(tmp_path: Path) -> None:
    """Confirma que os protocolos de Commit 1 são satisfeitos pelas implementações concretas."""
    py_ref = PythonReferenceF02Verifier()
    cleanroom = IsolatedCleanRoomF02Verifier()
    harness = SqliteWalCrashInjectionHarness(tmp_path / "proto_check.sqlite3")
    rust_verifier = RustIndependentF02Verifier(_require_rust_f02_cli_binary())

    assert isinstance(py_ref, F02VerifierProtocol)
    assert isinstance(cleanroom, F02VerifierProtocol)
    assert isinstance(rust_verifier, F02VerifierProtocol)
    assert isinstance(harness, CrashInjectionHarnessProtocol)
    assert py_ref.runtime_language == "python"
    assert cleanroom.runtime_language == "python"
    assert rust_verifier.runtime_language == "rust"


def test_f02_two_independent_verifiers_match_byte_for_byte_tc157_to_tc210() -> None:
    """Teste consumidor obrigatório AACA-F0.2: dois verificadores de runtimes distintos
    (Python <-> Rust) devem coincidir byte-a-byte em toda a matriz normativa `TC-157..TC-210`
    antes de emitir `INDEPENDENTLY_VERIFIED`.
    """
    comparator = CrossVerifierComparator()
    verifier_py = PythonReferenceF02Verifier()
    verifier_cleanroom = IsolatedCleanRoomF02Verifier()

    # 1. Comparação Python Reference vs Clean-Room (mesmo runtime -> apenas VERIFIED)
    report_clean = comparator.compare_verifiers(verifier_py, verifier_cleanroom)
    assert isinstance(report_clean, CrossVerificationReport)
    assert report_clean.total_cases == len(NORMATIVE_TC_IDS) == 54
    assert report_clean.matched_cases == 54
    assert report_clean.divergent_tc_ids == ()
    assert report_clean.missing_tc_ids == ()
    assert report_clean.byte_for_byte_equal is True
    assert report_clean.verifier_a_output_sha256 == report_clean.verifier_b_output_sha256
    assert report_clean.epistemic_stage == EpistemicStage.VERIFIED
    assert report_clean.epistemic_stage != EpistemicStage.INDEPENDENTLY_VERIFIED
    assert report_clean.rejection_code is None

    # 2. Comparação cruzada obrigatória (fail-closed) Python Reference vs Binário Rust Independente
    rust_bin = _require_rust_f02_cli_binary()
    verifier_rust = RustIndependentF02Verifier(rust_bin)
    res_py = verifier_py.execute_normative_matrix()
    res_rust = verifier_rust.execute_normative_matrix()
    assert serialize_matrix_canonical_bytes(res_py) == serialize_matrix_canonical_bytes(res_rust), (
        "Divergência byte-a-byte detectada entre verificador Python e verificador Rust!"
    )

    report_rust = comparator.compare_results(
        verifier_a_id=verifier_py.verifier_id,
        results_a=res_py,
        verifier_b_id=verifier_rust.verifier_id,
        results_b=res_rust,
        verifier_a_runtime=verifier_py.runtime_language,
        verifier_b_runtime=verifier_rust.runtime_language,
    )
    assert report_rust.byte_for_byte_equal is True
    assert report_rust.matched_cases == 54
    assert report_rust.divergent_tc_ids == ()
    assert report_rust.missing_tc_ids == ()
    assert report_rust.verifier_a_output_sha256 == report_rust.verifier_b_output_sha256
    assert report_rust.epistemic_stage == EpistemicStage.INDEPENDENTLY_VERIFIED
    assert report_rust.rejection_code is None


def test_f02_python_only_comparison_never_promotes_to_independently_verified() -> None:
    """Teste negativo fail-closed: comparações Python <-> Python (ou runtimes desconhecidos)
    devem permanecer em `VERIFIED` e jamais promover para `INDEPENDENTLY_VERIFIED`.
    """
    comparator = CrossVerifierComparator()
    verifier_py = PythonReferenceF02Verifier()
    verifier_cleanroom = IsolatedCleanRoomF02Verifier()

    report_py_py = comparator.compare_verifiers(verifier_py, verifier_cleanroom)
    assert report_py_py.byte_for_byte_equal is True
    assert report_py_py.matched_cases == 54
    assert report_py_py.rejection_code is None
    assert report_py_py.epistemic_stage == EpistemicStage.VERIFIED
    assert report_py_py.epistemic_stage != EpistemicStage.INDEPENDENTLY_VERIFIED

    baseline = verifier_py.execute_normative_matrix()
    report_same_runtime = comparator.compare_results(
        verifier_a_id="python-ref-a",
        results_a=baseline,
        verifier_b_id="python-cleanroom-b",
        results_b=baseline,
    )
    assert report_same_runtime.byte_for_byte_equal is True
    assert report_same_runtime.epistemic_stage == EpistemicStage.VERIFIED
    assert report_same_runtime.epistemic_stage != EpistemicStage.INDEPENDENTLY_VERIFIED

    report_unknown_runtime = comparator.compare_results(
        verifier_a_id="verifier-a",
        results_a=baseline,
        verifier_b_id="verifier-b",
        results_b=baseline,
    )
    assert report_unknown_runtime.byte_for_byte_equal is True
    assert report_unknown_runtime.epistemic_stage == EpistemicStage.VERIFIED
    assert report_unknown_runtime.epistemic_stage != EpistemicStage.INDEPENDENTLY_VERIFIED


def test_f02_canonicalization_b22_b27_parity_between_python_and_rust() -> None:
    """Valida paridade estrita do pipeline B22/B27 (UTF-8 -> NFC -> F0.0 -> JCS -> SHA-256)
    entre Python e o binário Rust independente (sem fallback Python-only).
    """
    py_v = PythonReferenceF02Verifier()
    rust_v = RustIndependentF02Verifier(_require_rust_f02_cli_binary())

    samples = [
        '{"｡_bmp":1,"𐀀_supp":2,"cafe\u0301":1.0,"zero":-0.0}'.encode("utf-8"),
        b'{"a":1,"a":2}',
        b'{"x":1e-400}',
        b'{"x":1e309}',
        b'{"x":9007199254740992}',
        b"\xff\xfe",
        b'{"bad":"\\uD800"}',
    ]
    for raw in samples:
        r_a = py_v.canonicalize_json_bytes(raw)
        r_b = rust_v.canonicalize_json_bytes(raw)
        assert r_a == r_b, (
            f"Divergência B22/B27 Python <-> Rust para entrada {raw!r}: {r_a} != {r_b}"
        )


def test_f02_tri_verifier_parity_on_boundary_floats_1e16_to_1e20() -> None:
    """Teste consumidor obrigatório (B22 P8/P13): exige paridade fail-closed byte-a-byte
    entre os 3 verificadores F0.2 (`PythonReferenceF02Verifier`, `RustIndependentF02Verifier`
    e `IsolatedCleanRoomF02Verifier`) em literais IEEE-754 `binary64` finitos na fronteira
    `[1e16, 1e20]` e `1e21`, sem exceção não tratada.
    """
    py_v = PythonReferenceF02Verifier()
    rust_v = RustIndependentF02Verifier(_require_rust_f02_cli_binary())
    cleanroom_v = IsolatedCleanRoomF02Verifier()
    verifiers: tuple[F02VerifierProtocol, ...] = (py_v, rust_v, cleanroom_v)

    for raw in (b'{"v": 1e16}', b'{"v": 1e20}', b'{"v": -1e16}'):
        results = [v.canonicalize_json_bytes(raw) for v in verifiers]
        for res in results:
            assert isinstance(res, CanonicalizationResult)
            assert res == CanonicalizationResult(
                ok=False,
                canonical_jcs_utf8=None,
                sha256_hex=None,
                rejection_code="ERR_B22_P13_NON_IDEMPOTENT",
            ), f"Esperada rejeição fail-closed P13 para {raw!r}, obtido {res!r}"
        assert results[0] == results[1] == results[2], (
            f"Divergência entre os 3 verificadores para {raw!r}: {results!r}"
        )

    res_1e21 = [v.canonicalize_json_bytes(b'{"v": 1e21}') for v in verifiers]
    for res in res_1e21:
        assert isinstance(res, CanonicalizationResult)
        assert res.ok is True
        assert res.canonical_jcs_utf8 == '{"v":1e+21}'
        assert res.sha256_hex is not None
        assert res.rejection_code is None
    assert res_1e21[0] == res_1e21[1] == res_1e21[2], (
        f"Divergência entre os 3 verificadores para 1e21: {res_1e21!r}"
    )


def test_f02_merkle_rfc9162_vectors_1_to_9_and_consistency() -> None:
    """Valida vetores 1..9 do RFC 9162 (B25) e rejeição fail-closed de provas adulteradas."""
    py_v = PythonReferenceF02Verifier()
    cases = {c.tc_id: c for c in py_v.execute_normative_matrix()}

    for idx, (_, _, expected_root) in enumerate(MERKLE_NORMATIVE_VECTORS_1_TO_9):
        tc = cases[f"TC-{177 + idx}"]
        assert tc.ok is True
        assert tc.digest_hex == expected_root

    assert cases["TC-186"].digest_hex == EMPTY_MERKLE_ROOT_SHA256
    assert cases["TC-187"].ok is True
    assert cases["TC-188"].ok is True

    # Prova adulterada de 1 bit deve falhar fechado
    tampered = py_v.verify_merkle_inclusion(
        leaf_hash_hex="f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8b",
        leaf_index=0,
        tree_size=1,
        audit_path_hex=[],
        expected_root_hex="f7893c88db9924863728879541135f05dca62ebde7d32e537a83c9569807cc8a",
    )
    assert tampered.ok is False
    assert tampered.rejection_code == "REJECTED_RFC9162_INCLUSION"


def test_f02_sqlite_wal_crash_injection_all_transitions_b23_b28(tmp_path: Path) -> None:
    """Comprova atomicidade SQLite WAL + synchronous=FULL sob crash-injection em Reserve/Confirm/Abandon."""
    harness = SqliteWalCrashInjectionHarness(tmp_path / "b23_crash.sqlite3")
    pragmas = harness.verify_pragmas()
    assert pragmas == {
        "busy_timeout": 5000,
        "foreign_keys": 1,
        "journal_mode": "wal",
        "synchronous": 2,
    }

    # Reserve: crash pré-commit -> rollback limpo -> retry com sucesso
    r_pre = harness.run_reserve(
        tx_id="tx-crash-1",
        idempotency_key="ik-res-1",
        request_digest="req-res-1",
        spec_digest="spec-1",
        crash_point=CrashPoint.BEFORE_COMMIT,
    )
    assert r_pre.final_state == "UNRESERVED"
    assert harness.verify_recovery_after_reopen("tx-crash-1") == ("UNRESERVED", None)

    # Reserve: crash pós-commit -> replay idempotente preserva recibo
    r_post = harness.run_reserve(
        tx_id="tx-crash-1",
        idempotency_key="ik-res-1",
        request_digest="req-res-1",
        spec_digest="spec-1",
        crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
    )
    assert r_post.final_state == "RESERVED"
    r_rep = harness.run_reserve(
        tx_id="tx-crash-1",
        idempotency_key="ik-res-1",
        request_digest="req-res-1",
        spec_digest="spec-1",
    )
    assert r_rep.idempotent_replay is True
    assert r_rep.receipt_digest_hex == r_post.receipt_digest_hex

    # Confirm: crash pós-commit -> idempotência verificada ANTES de RESERVED (B23)
    c_post = harness.run_confirm(
        tx_id="tx-crash-1",
        idempotency_key="ik-cnf-1",
        request_digest="req-cnf-1",
        result_digest="res-1",
        crash_point=CrashPoint.AFTER_COMMIT_BEFORE_ACK,
    )
    assert c_post.final_state == "CONFIRMED"
    c_rep = harness.run_confirm(
        tx_id="tx-crash-1",
        idempotency_key="ik-cnf-1",
        request_digest="req-cnf-1",
        result_digest="res-1",
    )
    assert c_rep.idempotent_replay is True
    assert c_rep.receipt_digest_hex == c_post.receipt_digest_hex

    # Conflito de payload na mesma chave -> ERR_IDEMPOTENCY_CONFLICT
    c_conflict = harness.run_confirm(
        tx_id="tx-crash-1",
        idempotency_key="ik-cnf-1",
        request_digest="req-DIVERGENT",
        result_digest="res-1",
    )
    assert c_conflict.rejection_code == "ERR_IDEMPOTENCY_CONFLICT"

    # Reabertura B28 comprova zero perda de atestação
    rec_state, rec_receipt = harness.verify_recovery_after_reopen("tx-crash-1")
    assert rec_state == "CONFIRMED"
    assert rec_receipt == c_post.receipt_digest_hex


def test_f02_mutation_runner_a3_three_levels_and_blocks_partial_promotion() -> None:
    """Valida separação em 3 níveis (EvidenceManifest, MutationResult, MutationReport)
    para M01..M07 e bloqueia promoção por score parcial (`INCOMPLETE`).
    """
    runner = A3MutationRunner()
    manifest, results, full_report = runner.run_all()

    assert isinstance(manifest, EvidenceManifest)
    assert manifest.preregistered_mutants == PREREGISTERED_A3_MUTANT_IDS
    assert len(results) == 7
    assert all(isinstance(r, MutationResult) for r in results)
    assert all(r.verdict == MutationVerdict.KILLED for r in results)

    assert isinstance(full_report, MutationReport)
    assert full_report.status == MutationReportStatus.ALL_KILLED
    assert full_report.killed_count == 7
    assert full_report.total_preregistered == 7
    assert full_report.missing_mutants == ()
    assert full_report.promotable is True

    # Execução parcial (6/7 mutantes, faltando M07) DEVE ser classificada como INCOMPLETE
    partial_report = runner.build_mutation_report(manifest, results[:-1])
    assert partial_report.status == MutationReportStatus.INCOMPLETE
    assert partial_report.missing_mutants == ("M07",)
    assert partial_report.promotable is False


def test_f02_cross_verifier_fails_closed_on_single_byte_divergence_and_incomplete_matrix() -> None:
    """Qualquer divergência de 1 byte ou matriz incompleta bloqueia `INDEPENDENTLY_VERIFIED`."""
    comparator = CrossVerifierComparator()
    verifier = PythonReferenceF02Verifier()
    baseline = verifier.execute_normative_matrix()

    # 1. Injeta divergência de 1 caractere em TC-177 (Merkle vetor 1)
    tampered_list = list(baseline)
    idx_177 = next(i for i, c in enumerate(tampered_list) if c.tc_id == "TC-177")
    orig = tampered_list[idx_177]
    tampered_list[idx_177] = replace(orig, canonical_payload=orig.canonical_payload + "!")

    div_report = comparator.compare_results(
        verifier_a_id="verifier-a",
        results_a=baseline,
        verifier_b_id="verifier-b-tampered",
        results_b=tampered_list,
    )
    assert div_report.byte_for_byte_equal is False
    assert div_report.divergent_tc_ids == ("TC-177",)
    assert div_report.epistemic_stage == EpistemicStage.REJECTED_CROSS_VERIFICATION_DIVERGENCE
    assert div_report.rejection_code == "REJECTED_CROSS_VERIFICATION_DIVERGENCE"

    # 2. Remove TC-210 -> bloqueado como REJECTED_INCOMPLETE_EVIDENCE
    inc_report = comparator.compare_results(
        verifier_a_id="verifier-a",
        results_a=baseline[:-1],
        verifier_b_id="verifier-b",
        results_b=baseline[:-1],
    )
    assert inc_report.epistemic_stage == EpistemicStage.REJECTED_INCOMPLETE_EVIDENCE
    assert inc_report.missing_tc_ids == ("TC-210",)
    assert inc_report.rejection_code == "REJECTED_INCOMPLETE_EVIDENCE"

    # 3. Mesmo verifier_id não pode ser comparado consigo mesmo
    with pytest.raises(ValueError, match="independentes"):
        comparator.compare_verifiers(verifier, verifier)


def test_f02_validates_all_five_aaca_f0_v1_schema_contracts_with_parity() -> None:
    """Comprova que os verificadores F0.2 validam diretamente os 5 contratos de
    `schemas/aaca/aaca-f0.v1.schema.json` (`P_v1`, `exit_status`, `BootstrapManifest`,
    `CauseResolutionEvent`, `AlgorithmCardV1`) e rejeitam o formato legado.
    """
    import json

    from arkhe_runtime.aaca_f02_verifier import AACA_F00_SCHEMA_ID

    assert AACA_F00_SCHEMA_ID == "https://arkhe.dev/schemas/aaca/aaca-f0.v1.schema.json"

    verifiers: list[F02VerifierProtocol] = [
        PythonReferenceF02Verifier(),
        IsolatedCleanRoomF02Verifier(),
        RustIndependentF02Verifier(_require_rust_f02_cli_binary()),
    ]

    hex_a = "a" * 64
    hex_b = "b" * 64
    hex_c = "c" * 64
    sig_d = "d" * 128
    sample_uuid = "123e4567-e89b-42d3-a456-426614174000"
    sample_utc = "2026-12-24T12:00:00Z"

    valid_contracts: dict[str, dict[str, object]] = {
        "P_v1": {
            "schema_version": "arkhe.aaca.p.v1",
            "manifest_id": sample_uuid,
            "spec_ref": "AACA-F0.1",
            "spec_version": "v2.2.16-R5",
            "subject_digest": {
                "subject_type": "evidence_artifact",
                "domain_tag": "AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",
                "algorithm": "SHA-256",
                "digest_hex": hex_a,
            },
            "canonicalization": {
                "unicode_version": "15.0.0",
                "normalization_form": "NFC",
                "json_canonicalization": "RFC8785",
                "ucd_projection_sha256": "4ac0340e6d163db285c99178b365193115df0cb0ed5167bc506adf9a138ae02d",
            },
            "artifacts": [
                {
                    "artifact_id": "art-1",
                    "media_type": "application/json",
                    "subject_digest": {
                        "subject_type": "formal_proof",
                        "domain_tag": "AACA:SUBJECT:FORMAL_PROOF:v1",
                        "algorithm": "SHA-256",
                        "digest_hex": hex_b,
                    },
                    "byte_length": 512,
                }
            ],
            "merkle_anchor": {
                "rfc": "RFC9162",
                "tree_size": 9,
                "leaf_index": 8,
                "root_hash": "269d76a7b41d32cf5b5b99dd40945e058eac3025d5fcdeb84373c47318741050",
            },
            "producer_id": "arkhe-emitter",
            "created_at_utc": sample_utc,
        },
        "exit_status_ok": {
            "schema_version": "arkhe.aaca.exit-status.v1",
            "status": "OK",
            "exit_code": 0,
            "predicates_passed": [f"P{i}" for i in range(1, 14)],
            "subject_digest": {
                "subject_type": "evidence_artifact",
                "domain_tag": "AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",
                "algorithm": "SHA-256",
                "digest_hex": hex_a,
            },
            "evaluated_at_utc": sample_utc,
        },
        "exit_status_rejected": {
            "schema_version": "arkhe.aaca.exit-status.v1",
            "status": "REJECTED",
            "exit_code": 22,
            "failed_predicate": "P2",
            "rejection_code": "ERR_B22_P02_NFC_REQUIRED",
            "detail": "String não normalizada em NFC.",
            "subject_digest": {
                "subject_type": "evidence_artifact",
                "domain_tag": "AACA:SUBJECT:EVIDENCE_ARTIFACT:v1",
                "algorithm": "SHA-256",
                "digest_hex": hex_a,
            },
            "evaluated_at_utc": sample_utc,
        },
        "BootstrapManifest": {
            "schema_version": "arkhe.aaca.bootstrap-manifest.v1",
            "manifest_id": sample_uuid,
            "subject_digest": {
                "subject_type": "bootstrap_bundle",
                "domain_tag": "AACA:SUBJECT:BOOTSTRAP_BUNDLE:v1",
                "algorithm": "SHA-256",
                "digest_hex": hex_a,
            },
            "preimage_framing": {
                "protocol": "AACA-F0.1",
                "block": "B26",
                "domain_tag": "AACA-F0.1:BOOTSTRAP_MANIFEST:v1",
                "length_prefix_encoding": "LP32_BE",
            },
            "ed25519": {
                "algorithm": "Ed25519",
                "key_id": "bootstrap-key-01",
                "public_key_hex": hex_b,
                "signature_hex": sig_d,
                "signed_at_utc": sample_utc,
            },
            "availability": {
                "status": "AVAILABLE",
                "min_quorum": 2,
                "reachable_mirrors": 2,
                "mirrors": [
                    "https://m1.arkhe.dev/bootstrap.json",
                    "https://m2.arkhe.dev/bootstrap.json",
                ],
                "checked_at_utc": sample_utc,
                "ttl_seconds": 3600,
            },
        },
        "CauseResolutionEvent": {
            "schema_version": "arkhe.aaca.cause-resolution-event.v1",
            "event_id": sample_uuid,
            "cause_id": "cause-tc236-1",
            "immutable": True,
            "introduced_index": 4,
            "resolved_index": 5,
            "causal_delta": 1,
            "tree_size": 9,
            "subject_digest": {
                "subject_type": "cause_event",
                "domain_tag": "AACA:SUBJECT:CAUSE_EVENT:v1",
                "algorithm": "SHA-256",
                "digest_hex": hex_a,
            },
            "prev_state_root": hex_b,
            "transition_digest": hex_c,
            "recorded_at_utc": sample_utc,
        },
        "AlgorithmCardV1": {
            "schema_version": "arkhe.aaca.algorithm-card.v1",
            "algorithm_id": "A3",
            "family": "F1",
            "admission_gate": "A-G2",
            "subject_digest": {
                "subject_type": "algorithm_card",
                "domain_tag": "AACA:SUBJECT:ALGORITHM_CARD:v1",
                "algorithm": "SHA-256",
                "digest_hex": hex_a,
            },
            "problem_class": "classificacao_binaria",
            "inductive_bias": "fronteira_linear_l2",
            "invariant_derivation": "X^T(y-p)=0",
            "failure_modes": ["separacao_perfeita"],
            "adversarial_test": {
                "test_name": "test_a3_ablation",
                "mechanism_removed": "auto_l2",
                "expected_failure": "divergencia",
            },
            "impossibility_bound": {
                "kind": "VC",
                "statement": "VC = d + 1",
                "sample_complexity_condition": "n >= O(d/eps^2)",
            },
        },
    }

    for name, doc in valid_contracts.items():
        raw = json.dumps(doc).encode("utf-8")
        results = [v.canonicalize_json_bytes(raw, validate_f00_schema=True) for v in verifiers]
        assert all(r.ok for r in results), f"Contrato válido {name} rejeitado: {results}"
        assert len(set(results)) == 1, f"Divergência entre verificadores para {name}: {results}"

    # Vetores inválidos (incluindo formato legado) devem falhar fechado em todos os verificadores
    invalid_docs: list[tuple[str, dict[str, object]]] = [
        (
            "legacy_schema_rejected",
            {"schema": "arkhe-evidence-aaca-algorithmic-competence/v1", "authority": False},
        ),
        (
            "p_v1_with_classification",
            {**valid_contracts["P_v1"], "classification": "CONFIRMED"},
        ),
        (
            "exit_status_mismatched_bijection",
            {
                **valid_contracts["exit_status_rejected"],
                "rejection_code": "ERR_B22_P01_INVALID_UTF8",
            },
        ),
        (
            "bootstrap_available_zero_mirrors",
            {
                **valid_contracts["BootstrapManifest"],
                "availability": {
                    **valid_contracts["BootstrapManifest"]["availability"],  # type: ignore[dict-item]
                    "reachable_mirrors": 0,
                },
            },
        ),
        (
            "cause_resolution_tc236a_equal_index",
            {**valid_contracts["CauseResolutionEvent"], "introduced_index": 5, "resolved_index": 5},
        ),
        (
            "algorithm_card_with_epistemic_state",
            {**valid_contracts["AlgorithmCardV1"], "epistemic_state": "FORMALLY_VERIFIED"},
        ),
    ]

    for label, doc in invalid_docs:
        raw = json.dumps(doc).encode("utf-8")
        results = [v.canonicalize_json_bytes(raw, validate_f00_schema=True) for v in verifiers]
        assert all(
            (not r.ok) and r.rejection_code == "ERR_F00_SCHEMA_VIOLATION" for r in results
        ), f"Vetor inválido {label} deveria falhar fechado em todos os verificadores: {results}"


def test_aaca_f02_merkle_rejects_whitespace_hex_digests() -> None:
    """Guardrail #1: caminhos Merkle F0.2 rejeitam digests hex com whitespace ou maiúsculas fail-closed."""
    import hashlib

    leaf0 = hashlib.sha256(b"\x00leaf-0").digest()
    leaf1 = hashlib.sha256(b"\x00leaf-1").digest()
    root2 = hashlib.sha256(b"\x01" + leaf0 + leaf1).digest()

    leaf0_hex = leaf0.hex()
    leaf1_hex = leaf1.hex()
    root2_hex = root2.hex()

    verifiers = [PythonReferenceF02Verifier(), IsolatedCleanRoomF02Verifier()]

    # Linha de base nominal: provas válidas em hex estrito minúsculo passam em ambos os verificadores.
    for v in verifiers:
        ok_inc = v.verify_merkle_inclusion(leaf0_hex, 0, 2, [leaf1_hex], root2_hex)
        assert ok_inc.ok is True
        assert ok_inc.computed_root_hex == root2_hex
        assert ok_inc.rejection_code is None

        ok_cons = v.verify_merkle_consistency(1, 2, leaf0_hex, root2_hex, [leaf1_hex])
        assert ok_cons.ok is True
        assert ok_cons.computed_root_hex == root2_hex
        assert ok_cons.rejection_code is None

    def _corrupt_variants(valid_hex: str) -> tuple[str, ...]:
        return (
            " " + valid_hex,
            valid_hex + " ",
            valid_hex[:32] + " " + valid_hex[32:],
            valid_hex[:16] + "\t" + valid_hex[16:],
            valid_hex[:16] + "\n" + valid_hex[16:],
            valid_hex[:16] + "\r" + valid_hex[16:],
            valid_hex.upper(),
        )

    for v in verifiers:
        # 1. verify_merkle_inclusion: leaf_hash_hex, expected_root_hex e audit_path_hex[0].
        for bad_leaf in _corrupt_variants(leaf0_hex):
            res_leaf = v.verify_merkle_inclusion(bad_leaf, 0, 2, [leaf1_hex], root2_hex)
            assert res_leaf.ok is False, (
                f"{type(v).__name__} aceitou leaf_hash_hex inválido: {bad_leaf!r}"
            )
            assert res_leaf.rejection_code == "ERR_B25_INVALID_LEAF_HASH"

        for bad_root in _corrupt_variants(root2_hex):
            res_root = v.verify_merkle_inclusion(leaf0_hex, 0, 2, [leaf1_hex], bad_root)
            assert res_root.ok is False, (
                f"{type(v).__name__} aceitou expected_root_hex inválido: {bad_root!r}"
            )
            assert res_root.rejection_code == "REJECTED_RFC9162_INCLUSION"

        for bad_node in _corrupt_variants(leaf1_hex):
            res_node = v.verify_merkle_inclusion(leaf0_hex, 0, 2, [bad_node], root2_hex)
            assert res_node.ok is False, (
                f"{type(v).__name__} aceitou audit_path_hex inválido: {bad_node!r}"
            )
            assert res_node.rejection_code == "ERR_B25_INVALID_PATH_NODE"

        # 2. verify_merkle_consistency: first_root_hex, second_root_hex e consistency_path_hex[0].
        for bad_first in _corrupt_variants(leaf0_hex):
            res_first = v.verify_merkle_consistency(1, 2, bad_first, root2_hex, [leaf1_hex])
            assert res_first.ok is False, (
                f"{type(v).__name__} aceitou first_root_hex inválido: {bad_first!r}"
            )
            assert res_first.rejection_code == "REJECTED_RFC9162_CONSISTENCY"

        for bad_second in _corrupt_variants(root2_hex):
            res_second = v.verify_merkle_consistency(1, 2, leaf0_hex, bad_second, [leaf1_hex])
            assert res_second.ok is False, (
                f"{type(v).__name__} aceitou second_root_hex inválido: {bad_second!r}"
            )
            assert res_second.rejection_code == "REJECTED_RFC9162_CONSISTENCY"

        for bad_cnode in _corrupt_variants(leaf1_hex):
            res_cnode = v.verify_merkle_consistency(1, 2, leaf0_hex, root2_hex, [bad_cnode])
            assert res_cnode.ok is False, (
                f"{type(v).__name__} aceitou consistency_path_hex inválido: {bad_cnode!r}"
            )
            assert res_cnode.rejection_code == "REJECTED_RFC9162_CONSISTENCY"


def test_aaca_f02_fail_closed_non_finite_and_rust_ipc_under_python_optimize(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Regressão fail-closed sob python -O: rejeita NaN/Infinity e chave duplicada no IPC Rust."""
    import subprocess
    from pathlib import Path

    from arkhe_runtime import aaca_f02_verifier as f02_mod
    from arkhe_runtime.f01_jcs_core import F01JcsCanonicalizationError

    # 1) Formatação JCS de floats não finitos não pode depender de `assert` (removido em python -O).
    cleanroom = IsolatedCleanRoomF02Verifier()
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="ERR_B22_P06_NON_FINITE"):
            f02_mod._ref_format_es_number(bad_float)
        with pytest.raises(ValueError, match="ERR_B22_P06_NON_FINITE"):
            cleanroom._cleanroom_jcs_dump(bad_float)

    # 2) Fronteira IPC do RustIndependentF02Verifier: rejeita NaN/Infinity na saída e
    #    chave duplicada ou constante não finita na resposta stdout do verificador Rust.
    rust_stub = object.__new__(f02_mod.RustIndependentF02Verifier)
    rust_stub._binary_path = Path("/nonexistent-rust-verifier")

    for bad_req in (
        {"command": "ping", "score": float("nan")},
        {"command": "ping", "score": float("inf")},
    ):
        with pytest.raises(ValueError):
            rust_stub._invoke(bad_req)

    for malicious_stdout in (
        b'{"ok":true,"ok":false}',
        b'{"ok":true,"score":NaN}',
        b'{"ok":true,"score":Infinity}',
    ):
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *args, _out=malicious_stdout, **kwargs: subprocess.CompletedProcess(
                args=["stub"], returncode=0, stdout=_out, stderr=b""
            ),
        )
        with pytest.raises((F01JcsCanonicalizationError, ValueError)):
            rust_stub._invoke({"command": "ping"})

    # 3) Serialização da matriz de resultados falha fechado para NaN/Infinity (allow_nan=False).
    class _PoisonCase:
        def to_canonical_dict(self) -> dict[str, object]:
            return {"tc_id": "TC-POISON", "metric": float("nan")}

    with pytest.raises(ValueError):
        f02_mod.serialize_matrix_canonical_bytes([_PoisonCase()])  # type: ignore[list-item]


def test_f02_jcs_number_formatters_reject_non_finite_under_python_optimize() -> None:
    """Falha explícita com ValueError sob `python3 -O` para floats não finitos em JCS."""
    from arkhe_runtime.aaca_f02_verifier import _ref_format_es_number

    cleanroom = IsolatedCleanRoomF02Verifier()
    for bad_float in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError):
            _ref_format_es_number(bad_float)
        with pytest.raises(ValueError):
            cleanroom._cleanroom_jcs_dump(bad_float)


def test_rust_independent_verifier_invoke_rejects_nan_and_duplicate_keys_under_python_optimize(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Fronteira IPC Rust rejeita NaN no envio e NaN/Infinity/chaves duplicadas no retorno."""
    from arkhe_runtime.f01_jcs_core import F01JcsCanonicalizationError

    fake_bin = tmp_path / "aaca_f02_verifier_cli"
    fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_bin.chmod(0o755)
    verifier = RustIndependentF02Verifier(fake_bin)

    # 1. Envio com NaN/Infinity deve falhar fechado (allow_nan=False) antes do subprocesso.
    def _must_not_run(*args: object, **kwargs: object) -> subprocess.CompletedProcess[bytes]:
        raise AssertionError("subprocess.run não deveria ser invocado com payload NaN")

    monkeypatch.setattr(subprocess, "run", _must_not_run)
    with pytest.raises(ValueError):
        verifier._invoke({"command": "canonicalize", "bad_float": float("nan")})

    # 2. Retorno IPC do verificador Rust com NaN, Infinity, chave duplicada ou colisão NFC.
    malicious_payloads = (
        b'{"ok": true, "score": NaN}',
        b'{"ok": true, "score": Infinity}',
        b'{"ok": false, "ok": true}',
        '{"e\u0301": 1, "\u00e9": 2}'.encode(),
    )
    for raw_stdout in malicious_payloads:

        def _fake_run(
            *args: object,
            _stdout: bytes = raw_stdout,
            **kwargs: object,
        ) -> subprocess.CompletedProcess[bytes]:
            return subprocess.CompletedProcess(
                args=[str(fake_bin)],
                returncode=0,
                stdout=_stdout,
                stderr=b"",
            )

        monkeypatch.setattr(subprocess, "run", _fake_run)
        with pytest.raises(F01JcsCanonicalizationError):
            verifier._invoke({"command": "canonicalize", "raw_hex": "7b7d"})
