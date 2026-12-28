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

import json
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
from arkhe_runtime.experiment_contract import jcs_canonical_bytes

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
        b'{"x":9007199254740993}',
        b'{"x":1e16}',
        b'{"x":1e20}',
        b"\xff\xfe",
        b'{"bad":"\\uD800"}',
    ]
    for raw in samples:
        r_a = py_v.canonicalize_json_bytes(raw)
        r_b = rust_v.canonicalize_json_bytes(raw)
        assert r_a == r_b, (
            f"Divergência B22/B27 Python <-> Rust para entrada {raw!r}: {r_a} != {r_b}"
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


def test_f02_exact_binary64_floats_1e16_to_1e20_idempotent_across_verifiers_and_experiment_contract() -> (
    None
):
    """Teste consumidor obrigatório (P8/P13): os três verificadores F0.2 (Python Reference,
    Clean-Room e Rust Independent) devem aceitar floats 1e16..1e20 e literais inteiros exatos em
    binary64 de forma idempotente e idêntica a `experiment_contract.jcs_canonical_bytes()`,
    rejeitando inteiros não-exatos (ex.: 9007199254740993) com `ERR_B22_P08_UNSAFE_INTEGER` e
    rejeitando valores > 2^53 - 1 em campos `SafeUInt53` F0.0 com `ERR_F00_SCHEMA_VIOLATION`.
    """
    verifiers: tuple[F02VerifierProtocol, ...] = (
        PythonReferenceF02Verifier(),
        IsolatedCleanRoomF02Verifier(),
        RustIndependentF02Verifier(_require_rust_f02_cli_binary()),
    )

    exact_cases: tuple[tuple[bytes, float], ...] = (
        (b'{"v":1e16}', 1e16),
        (b'{"v":10000000000000000}', 1e16),
        (b'{"v":1e17}', 1e17),
        (b'{"v":1e18}', 1e18),
        (b'{"v":1e19}', 1e19),
        (b'{"v":1e20}', 1e20),
        (b'{"v":100000000000000000000}', 1e20),
        (b'{"v":-1e16}', -1e16),
        (b'{"v":-100000000000000000000}', -1e20),
        (b'{"v":2.5e18}', 2.5e18),
        (b'{"v":9007199254740992}', float(2**53)),
        (b'{"v":9007199254740992.0}', float(2**53)),
    )

    for raw, py_val in exact_cases:
        expected_jcs = jcs_canonical_bytes({"v": py_val}).decode("utf-8")
        results = [v.canonicalize_json_bytes(raw) for v in verifiers]
        for v, res in zip(verifiers, results, strict=True):
            assert res.ok is True, (
                f"Verificador {v.verifier_id} rejeitou literal binary64 exato {raw!r}: {res}"
            )
            assert res.canonical_jcs_utf8 == expected_jcs, (
                f"Divergência JCS vs experiment_contract em {v.verifier_id} para {raw!r}: "
                f"{res.canonical_jcs_utf8!r} != {expected_jcs!r}"
            )
            # Re-parse explícito P13 sobre a saída canônica
            reparsed = v.canonicalize_json_bytes(expected_jcs.encode("utf-8"))
            assert reparsed == res, (
                f"Falha de idempotência P13 em {v.verifier_id} para {expected_jcs!r}: "
                f"{reparsed} != {res}"
            )
        assert len(set(results)) == 1, f"Divergência entre verificadores para {raw!r}: {results}"

    # Inteiros não-exatos em binary64 DEVEM falhar fechado com ERR_B22_P08_UNSAFE_INTEGER
    non_exact_cases: tuple[bytes, ...] = (
        b'{"v":9007199254740993}',
        b'{"v":-9007199254740993}',
        b'{"v":10000000000000001}',
        b'{"v":100000000000000000001}',
    )
    for raw in non_exact_cases:
        results = [v.canonicalize_json_bytes(raw) for v in verifiers]
        for v, res in zip(verifiers, results, strict=True):
            assert res.ok is False and res.rejection_code == "ERR_B22_P08_UNSAFE_INTEGER", (
                f"Verificador {v.verifier_id} deveria rejeitar inteiro não-exato {raw!r} "
                f"com ERR_B22_P08_UNSAFE_INTEGER, obtido: {res}"
            )
        assert len(set(results)) == 1

    # Overflow inteiro (> 1.7976931348623157e+308) DEVE falhar fechado com ERR_B22_P06_NON_FINITE
    overflow_raw = ('{"v":1' + ("0" * 309) + "}").encode("utf-8")
    overflow_results = [v.canonicalize_json_bytes(overflow_raw) for v in verifiers]
    for v, res in zip(verifiers, overflow_results, strict=True):
        assert res.ok is False and res.rejection_code == "ERR_B22_P06_NON_FINITE", (
            f"Verificador {v.verifier_id} deveria rejeitar overflow inteiro com "
            f"ERR_B22_P06_NON_FINITE, obtido: {res}"
        )

    # Em campos SafeUInt53 do schema F0.0, 2^53 (9007199254740992) e 1e16 DEVEM ser rejeitados
    hex_a = "a" * 64
    hex_b = "b" * 64
    hex_c = "c" * 64
    cause_base = {
        "schema_version": "arkhe.aaca.cause-resolution-event.v1",
        "event_id": "123e4567-e89b-42d3-a456-426614174000",
        "cause_id": "cause-p8-safeuint53",
        "immutable": True,
        "introduced_index": 0,
        "resolved_index": 1,
        "causal_delta": 1,
        "tree_size": 9007199254740992,
        "subject_digest": {
            "subject_type": "cause_event",
            "domain_tag": "AACA:SUBJECT:CAUSE_EVENT:v1",
            "algorithm": "SHA-256",
            "digest_hex": hex_a,
        },
        "prev_state_root": hex_b,
        "transition_digest": hex_c,
        "recorded_at_utc": "2026-12-24T12:00:00Z",
    }
    for unsafe_tree_size in (9007199254740992, 10000000000000000):
        f00_raw = json.dumps({**cause_base, "tree_size": unsafe_tree_size}).encode("utf-8")
        f00_results = [
            v.canonicalize_json_bytes(f00_raw, validate_f00_schema=True) for v in verifiers
        ]
        for v, res in zip(verifiers, f00_results, strict=True):
            assert res.ok is False and res.rejection_code == "ERR_F00_SCHEMA_VIOLATION", (
                f"Verificador {v.verifier_id} deveria rejeitar SafeUInt53={unsafe_tree_size} "
                f"em contrato F0.0 com ERR_F00_SCHEMA_VIOLATION, obtido: {res}"
            )
