"""Testes E2E de consumidor/integração para /reality-compiler/v1, CLI e gate RC-AC01..RC-AC25.

Exercita o servidor HTTP real (ThreadingHTTPServer em porta efêmera 127.0.0.1:0,
sem mocks de rede) e o CLI executável (main e python -m reality_compiler.service_cli).
"""

from __future__ import annotations

import ast
import asyncio
import hashlib
import importlib
import io
import json
import math
import os
import socket
import subprocess
import sys
import threading
import types
import urllib.error
import urllib.request
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any

import pytest

_PYTHON_ROOT = str(Path(__file__).resolve().parents[2])
if _PYTHON_ROOT not in sys.path:
    sys.path.insert(0, _PYTHON_ROOT)

from reality_compiler.service_cli import (  # noqa: E402
    _MAX_CHUNK_COUNT,
    API_PREFIX,
    CONTRACT_VERSION,
    DEFAULT_MAX_BODY_BYTES,
    DEFAULT_MAX_REQUEST_BODY_BYTES,
    EXIT_EPISTEMIC_OR_GATE_REJECTED,
    EXIT_OK,
    GATE_EVIDENCE_SCHEMA_VERSION,
    WAVE1_SUBSYSTEM_SPECS,
    ComplianceStatus,
    EpistemicRejectionError,
    EvidenceBundleInput,
    ExternalReviewEvidence,
    InvalidPayloadError,
    RcLab001Evidence,
    ReadinessVerdict,
    RealityCompilerBackend,
    RealityCompilerHTTPServer,
    RealityCompilerService,
    RealityCompilerServiceProtocol,
    SubsystemBinding,
    TestExecutionEvidence,
    Wave1DynamicBackend,
    _is_valid_sha256_digest,
    _load_cli_payload,
    _load_evidence_file,
    _read_chunked_body,
    _validate_http_framing_headers,
    build_arg_parser,
    build_fastapi_app,
    evaluate_readiness,
    main,
)


def _build_complete_test_executions() -> tuple[TestExecutionEvidence, ...]:
    return tuple(
        TestExecutionEvidence(
            test_id=f"RC-T{idx:03d}",
            invariant_id=f"RC-I{idx:02d}",
            positive_evidence=(f"RC-T{idx:03d}:positive:conformidade comportamental verificada",),
            negative_evidence=(
                f"RC-T{idx:03d}:negative:entrada adversarial rejeitada fail-closed",
            ),
            evidence_digest_sha256=hashlib.sha256(f"rc-test-{idx:03d}".encode()).hexdigest(),
            passed=True,
        )
        for idx in range(1, 17)
    )


def _build_complete_rc_lab_001() -> RcLab001Evidence:
    return RcLab001Evidence(
        lab_id="RC-LAB-001",
        seed=42,
        linear_status="FALSIFIED",
        quadratic_status="VERIFIED_IN_SCOPE",
        report_sha256=hashlib.sha256(b"rc-lab-001:42").hexdigest(),
        holdout_commitment_sha256=hashlib.sha256(b"holdout:42").hexdigest(),
    )


def _build_signed_external_review() -> ExternalReviewEvidence:
    return ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="independent-external-auditor-01",
        generator_id="reality-compiler-engine-v0.1",
        artifact_digest="sha256:" + hashlib.sha256(b"external-audit-artifact").hexdigest(),
        signature="ed25519:sig-external-auditor-01-verified",
        summary="Revisão externa independente assinada em escopo declarado.",
    )


def _build_complete_evidence_bundle(*, include_external_review: bool = True) -> EvidenceBundleInput:
    return EvidenceBundleInput(
        test_executions=_build_complete_test_executions(),
        rc_lab_001=_build_complete_rc_lab_001(),
        external_independent_review=(
            _build_signed_external_review() if include_external_review else None
        ),
    )


class _ReadyStubBackend(Wave1DynamicBackend):
    """Backend injetável com símbolos presentes para testar readiness fail-closed e RC-LAB-001."""

    def discover_subsystems(self) -> tuple[SubsystemBinding, ...]:
        return tuple(
            SubsystemBinding(
                module_name=module_name,
                available=True,
                expected_symbols=symbols,
                present_symbols=symbols,
                missing_symbols=(),
                error=None,
            )
            for module_name, symbols in WAVE1_SUBSYSTEM_SPECS
        )

    def run_rc_lab_001(self, *, seed: int = 42) -> dict[str, Any]:
        return {
            "lab_id": "RC-LAB-001",
            "seed": seed,
            "true_law_equation": "y = 0.5 * 9.81 * x^2",
            "linear_status": "FALSIFIED",
            "quadratic_status": "VERIFIED_IN_SCOPE",
            "cycle_stages_completed": [
                "RD_01_INGEST_AND_MODEL",
                "RD_02_PREDICT_AND_INTERVENE",
                "RD_03_INDEPENDENT_EVALUATION",
                "RD_04_THEORY_REVISION",
            ],
            "report_sha256": hashlib.sha256(f"rc-lab-001:{seed}".encode()).hexdigest(),
        }


@contextmanager
def _running_http_server(
    service: RealityCompilerService | None = None,
    *,
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
) -> Iterator[RealityCompilerHTTPServer]:
    server = RealityCompilerHTTPServer(
        ("127.0.0.1", 0),
        service=service,
        quiet=True,
        max_body_bytes=max_body_bytes,
    )
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def _http_json(
    base_url: str,
    method: str,
    path: str,
    payload: Mapping[str, Any] | None = None,
    *,
    raw_bytes: bytes | None = None,
) -> tuple[int, dict[str, Any]]:
    data: bytes | None = raw_bytes
    headers: dict[str, str] = {}
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    elif raw_bytes is not None:
        headers["Content-Type"] = "application/json; charset=utf-8"

    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return resp.status, body
    except urllib.error.HTTPError as err:
        body = json.loads(err.read().decode("utf-8"))
        return err.code, body


def test_protocols_and_health_readiness_http_e2e() -> None:
    backend = Wave1DynamicBackend()
    service = RealityCompilerService(backend=backend)
    assert isinstance(backend, RealityCompilerBackend)
    assert isinstance(service, RealityCompilerServiceProtocol)

    with _running_http_server(service) as server:
        status_h, health = _http_json(server.base_url, "GET", f"{API_PREFIX}/health")
        assert status_h == 200
        assert health["contract_version"] == CONTRACT_VERSION
        assert health["api_prefix"] == API_PREFIX
        assert len(health["subsystems"]) == 3

        status_r, readiness = _http_json(server.base_url, "GET", f"{API_PREFIX}/readiness")
        assert status_r == 200
        assert readiness["contract_version"] == CONTRACT_VERSION
        assert readiness["total_criteria"] == 25
        criterion_ids = [chk["criterion_id"] for chk in readiness["checks"]]
        assert criterion_ids == [f"RC-AC{i:02d}" for i in range(1, 26)]

        # Sem os módulos da Onda 1 no main, o portão DEVE ser fail-closed FREEZE_NOT_AUTHORIZED
        if not health["all_wave1_subsystems_available"]:
            assert readiness["verdict"] == ReadinessVerdict.FREEZE_NOT_AUTHORIZED.value
            assert len(readiness["missing_subsystems"]) > 0
            assert len(readiness["failing_criteria"]) > 0
            missing_statuses = {
                chk["status"]
                for chk in readiness["checks"]
                if chk["subsystem"] in readiness["missing_subsystems"]
            }
            assert missing_statuses == {ComplianceStatus.MISSING_SUBSYSTEM.value}


def test_readiness_fails_closed_when_only_symbols_exist_without_test_evidence(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Teste consumidor obrigatório: presença via importlib/hasattr nunca promove para READY_FOR_REVIEW."""
    # 1. Módulos sintéticos contendo apenas atributos dummy descobertos via importlib/hasattr
    fake_modules: dict[str, types.SimpleNamespace] = {
        module_name: types.SimpleNamespace(**dict.fromkeys(symbols, object()))
        for module_name, symbols in WAVE1_SUBSYSTEM_SPECS
    }
    real_import_module = importlib.import_module

    def _stub_import_module(name: str, package: str | None = None) -> Any:
        if name in fake_modules:
            return fake_modules[name]
        return real_import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", _stub_import_module)
    report_from_hasattr = evaluate_readiness()
    assert report_from_hasattr.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert report_from_hasattr.verdict is not ReadinessVerdict.READY_FOR_REVIEW
    assert report_from_hasattr.missing_subsystems == ()
    assert report_from_hasattr.failing_criteria == ()
    assert len(report_from_hasattr.implemented_criteria) == 25
    assert report_from_hasattr.tested_criteria == ()
    assert report_from_hasattr.verified_criteria == ()
    assert {chk.status for chk in report_from_hasattr.checks} == {ComplianceStatus.IMPLEMENTED}
    monkeypatch.undo()

    # 2. Backend injetado apenas com símbolos presentes (sem evidência comportamental)
    backend = _ReadyStubBackend()
    report = evaluate_readiness(backend=backend)
    assert report.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert report.missing_subsystems == ()
    assert report.failing_criteria == ()
    assert len(report.implemented_criteria) == 25
    assert report.tested_criteria == ()
    assert report.verified_criteria == ()
    assert {chk.status for chk in report.checks} == {ComplianceStatus.IMPLEMENTED}
    assert len(report.blocking_reasons) >= 18  # 16 testes + RC-LAB-001 + revisão externa

    service = RealityCompilerService(backend=backend)
    with _running_http_server(service) as server:
        status, readiness = _http_json(server.base_url, "GET", f"{API_PREFIX}/readiness")
        assert status == 200
        assert readiness["verdict"] == ReadinessVerdict.FREEZE_NOT_AUTHORIZED.value
        assert readiness["passed_criteria"] == 0
        assert readiness["verified_criteria_count"] == 0
        assert readiness["tested_criteria_count"] == 0
        assert readiness["implemented_criteria_count"] == 25
        assert readiness["missing_subsystems"] == []
        assert readiness["failing_criteria"] == []
        assert len(readiness["report_digest_sha256"]) == 64

    out_strict = io.StringIO()
    code_strict = main(
        ["readiness", "--json", "--strict"],
        service=service,
        stdout=out_strict,
        stderr=io.StringIO(),
    )
    assert code_strict == EXIT_EPISTEMIC_OR_GATE_REJECTED
    assert (
        json.loads(out_strict.getvalue())["verdict"] == ReadinessVerdict.FREEZE_NOT_AUTHORIZED.value
    )


def test_readiness_separates_tested_from_verified_in_scope_and_blocks_invalid_evidence() -> None:
    """Valida separação IMPLEMENTED -> TESTED -> VERIFIED_IN_SCOPE e bloqueios fail-closed."""
    backend = _ReadyStubBackend()

    # 1. Evidência comportamental completa (RC-T001..T016 + RC-LAB-001) sem revisão externa -> TESTED + FREEZE_NOT_AUTHORIZED
    tested_only = evaluate_readiness(
        backend=backend,
        evidence=_build_complete_evidence_bundle(include_external_review=False),
    )
    assert tested_only.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert len(tested_only.tested_criteria) == 25
    assert tested_only.verified_criteria == ()
    assert tested_only.implemented_criteria == ()
    assert {chk.status for chk in tested_only.checks} == {ComplianceStatus.TESTED}

    # 2. Revisão externa circular (reviewer_id == generator_id) bloqueia promoção
    circular_review = ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="reality-compiler-engine-v0.1",
        generator_id="reality-compiler-engine-v0.1",
        artifact_digest="sha256:" + "a" * 64,
        signature="ed25519:sig-circular",
    )
    rep_circular = evaluate_readiness(
        backend=backend,
        evidence=EvidenceBundleInput(
            test_executions=_build_complete_test_executions(),
            rc_lab_001=_build_complete_rc_lab_001(),
            external_independent_review=circular_review,
        ),
    )
    assert rep_circular.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert {chk.status for chk in rep_circular.checks} == {ComplianceStatus.TESTED}
    assert any("circular" in reason.lower() for reason in rep_circular.blocking_reasons)

    # 3. Revisão externa sem assinatura bloqueia promoção
    unsigned_review = ExternalReviewEvidence(
        status="VERIFIED_IN_SCOPE",
        reviewer_id="independent-external-auditor-01",
        generator_id="reality-compiler-engine-v0.1",
        artifact_digest="sha256:" + "b" * 64,
        signature="",
    )
    rep_unsigned = evaluate_readiness(
        backend=backend,
        evidence=EvidenceBundleInput(
            test_executions=_build_complete_test_executions(),
            rc_lab_001=_build_complete_rc_lab_001(),
            external_independent_review=unsigned_review,
        ),
    )
    assert rep_unsigned.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert {chk.status for chk in rep_unsigned.checks} == {ComplianceStatus.TESTED}

    # 4. Evidência negativa ausente ou digest zerado em RC-T010 impede promoção de RC-AC16/RC-AC25
    mutated_tests = list(_build_complete_test_executions())
    mutated_tests[9] = TestExecutionEvidence(
        test_id="RC-T010",
        invariant_id="RC-I10",
        positive_evidence=("RC-T010:positive",),
        negative_evidence=(),
        evidence_digest_sha256="0" * 64,
        passed=True,
    )
    rep_missing_neg = evaluate_readiness(
        backend=backend,
        evidence=EvidenceBundleInput(
            test_executions=tuple(mutated_tests),
            rc_lab_001=_build_complete_rc_lab_001(),
            external_independent_review=_build_signed_external_review(),
        ),
    )
    assert rep_missing_neg.verdict is ReadinessVerdict.FREEZE_NOT_AUTHORIZED
    assert "RC-AC16" in rep_missing_neg.implemented_criteria
    assert "RC-AC25" in rep_missing_neg.implemented_criteria


def test_readiness_ready_for_review_with_injected_complete_backend() -> None:
    service = RealityCompilerService(
        backend=_ReadyStubBackend(),
        evidence=_build_complete_evidence_bundle(include_external_review=True),
    )
    with _running_http_server(service) as server:
        status, readiness = _http_json(server.base_url, "GET", f"{API_PREFIX}/readiness")
        assert status == 200
        assert readiness["verdict"] == ReadinessVerdict.READY_FOR_REVIEW.value
        assert readiness["passed_criteria"] == 25
        assert readiness["verified_criteria_count"] == 25
        assert readiness["tested_criteria_count"] == 0
        assert readiness["implemented_criteria_count"] == 0
        assert readiness["missing_subsystems"] == []
        assert readiness["failing_criteria"] == []
        assert len(readiness["report_digest_sha256"]) == 64
        assert len(readiness["evidence_digest_sha256"]) == 64


def test_observations_http_canonical_digest_and_anti_laundering_fail_closed() -> None:
    service = RealityCompilerService()
    with _running_http_server(service) as server:
        status1, obs1 = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "source_id": "sensor-pendulum-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"y": 4.905, "x": 1.0},
            },
        )
        status2, obs2 = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "source_id": "sensor-pendulum-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"x": 1.0, "y": 4.905},
            },
        )
        assert status1 == 201
        assert status2 == 201
        assert obs1["canonical_payload_json"] == obs2["canonical_payload_json"]
        assert obs1["canonical_payload_json"] == '{"x":1,"y":4.905}'
        assert obs1["raw_digest_sha256"] == obs2["raw_digest_sha256"]
        assert len(obs1["raw_digest_sha256"]) == 64

        # Bloqueio fail-closed: mesmo observation_id com conteúdo divergente -> 422
        status_fixed1, obs_fixed1 = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "observation_id": "obs-immutable-check-01",
                "source_id": "sensor-pendulum-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"x": 1.0, "y": 4.905},
            },
        )
        assert status_fixed1 == 201
        assert obs_fixed1["observation_id"] == "obs-immutable-check-01"

        # Reenvio idempotente com mesmo observation_id e mesmo payload canônico -> 201
        status_fixed_idem, obs_fixed_idem = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "observation_id": "obs-immutable-check-01",
                "source_id": "sensor-pendulum-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"y": 4.905, "x": 1.0},
            },
        )
        assert status_fixed_idem == 201
        assert obs_fixed_idem["raw_digest_sha256"] == obs_fixed1["raw_digest_sha256"]

        # Mesmo observation_id com conteúdo divergente -> 422 fail-closed
        status_divergent, err_divergent = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "observation_id": "obs-immutable-check-01",
                "source_id": "sensor-pendulum-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"x": 1.0, "y": 9.81},
            },
        )
        assert status_divergent == 422
        assert err_divergent["error"]["code"] == "EPISTEMIC_LAUNDERING_BLOCKED"

        # Bloqueio fail-closed: is_synthetic=True
        status_syn, err_syn = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "source_id": "sim-generator-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": True,
                "payload": {"x": 1.0, "y": 4.905},
            },
        )
        assert status_syn == 422
        assert err_syn["error"]["code"] == "SYNTHETIC_OBSERVATION_BLOCKED"

        # Bloqueio fail-closed: epistemic_category != "OBSERVATION"
        status_cat, err_cat = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "source_id": "model-pred-01",
                "epistemic_category": "PREDICTION",
                "is_synthetic": False,
                "payload": {"x": 1.0, "y": 4.905},
            },
        )
        assert status_cat == 422
        assert err_cat["error"]["code"] == "EPISTEMIC_LAUNDERING_BLOCKED"

        # JSON malformado -> 400
        status_bad, err_bad = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            raw_bytes=b"{invalid-json",
        )
        assert status_bad == 400
        assert err_bad["error"]["code"] == "INVALID_JSON"


def test_hypotheses_compile_evaluate_and_lab_http_e2e() -> None:
    service = RealityCompilerService()
    with _running_http_server(service) as server:
        # 1. /hypotheses/validate (RC-I07)
        st_ok, hyp_ok = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/hypotheses/validate",
            {
                "hypothesis_id": "hyp-free-fall-quad",
                "statement": "y = 0.5 * 9.81 * x^2",
                "falsification_criteria": ["RMSE em holdout selado > 1.0 m"],
                "predicted_observable": "position_y",
            },
        )
        assert st_ok == 200
        assert hyp_ok["valid"] is True
        assert hyp_ok["falsifiable"] is True

        st_empty, hyp_err = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/hypotheses/validate",
            {
                "hypothesis_id": "hyp-unfalsifiable",
                "statement": "tudo pode acontecer",
                "falsification_criteria": [],
            },
        )
        assert st_empty == 422
        assert hyp_err["error"]["code"] == "NON_FALSIFIABLE_HYPOTHESIS"

        # 2. /compile (RC-I06)
        st_comp, comp_ok = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/compile",
            {
                "model_id": "free-fall-v1",
                "name": "FreeFallModel",
                "expression": "0.5 * 9.81 * x**2",
                "target": "FMI_3_0_2",
            },
        )
        assert st_comp == 200
        assert len(comp_ok["source_digest_sha256"]) == 64
        assert len(comp_ok["artifact_digest_sha256"]) == 64
        assert comp_ok["vvuq_status"] == "VERIFIED_IN_SCOPE"

        st_vvuq_fail, comp_err = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/compile",
            {
                "model_id": "free-fall-broken",
                "name": "FreeFallBroken",
                "expression": "0.5 * 9.81 * x**2",
                "vvuq_status": "FAILED",
            },
        )
        assert st_vvuq_fail == 422
        assert comp_err["error"]["code"] == "VVUQ_VERIFICATION_FAILED"

        # 3. /evaluate (RC-I03 / RC-I08 / RC-I15 / RC-AC21)
        st_conflate, eval_err = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/evaluate",
            {
                "hypothesis_id": "hyp-formal-only",
                "software_formal_proof": "LEAN_OR_WASM_PROVED",
                "requested_status": "VERIFIED_IN_SCOPE",
            },
        )
        assert st_conflate == 422
        assert eval_err["error"]["code"] == "EMPIRICAL_CONFLATION_BLOCKED"

        st_eval_ok, eval_ok = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/evaluate",
            {
                "hypothesis_id": "hyp-free-fall-quad",
                "software_formal_proof": "LEAN_OR_WASM_PROVED",
                "holdout_evidence": {
                    "sample_count": 16,
                    "rmse": 0.14,
                    "max_abs_error": 0.25,
                    "holdout_commitment_sha256": "a" * 64,
                    "audit_token_hash": "b" * 64,
                },
            },
        )
        assert st_eval_ok == 200
        assert eval_ok["empirical_status"] == "VERIFIED_IN_SCOPE"
        assert len(eval_ok["evaluation_digest_sha256"]) == 64

        # 4. /lab/rc-lab-001 (503 SUBSYSTEM_UNAVAILABLE quando evaluation_revision ausente)
        st_lab, lab_body = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/lab/rc-lab-001",
            {"seed": 42},
        )
        if service.health()["all_wave1_subsystems_available"]:
            assert st_lab == 200
            assert lab_body["lab_id"] == "RC-LAB-001"
        else:
            assert st_lab == 503
            assert lab_body["error"]["code"] == "SUBSYSTEM_UNAVAILABLE"

        # 5. Rota inexistente (404) e método inválido (405)
        st_404, _ = _http_json(server.base_url, "GET", f"{API_PREFIX}/unknown")
        assert st_404 == 404
        st_405, _ = _http_json(server.base_url, "GET", f"{API_PREFIX}/observations")
        assert st_405 == 405

    # Com backend completo injetado, /lab/rc-lab-001 retorna 200
    ready_service = RealityCompilerService(backend=_ReadyStubBackend())
    with _running_http_server(ready_service) as server:
        st_lab_ok, lab_ok = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/lab/rc-lab-001",
            {"seed": 7},
        )
        assert st_lab_ok == 200
        assert lab_ok["lab_id"] == "RC-LAB-001"
        assert lab_ok["seed"] == 7
        assert lab_ok["quadratic_status"] == "VERIFIED_IN_SCOPE"


def test_cli_main_and_module_execution_exit_codes() -> None:
    # 1. readiness --json e --strict (fail-closed)
    out = io.StringIO()
    err = io.StringIO()
    code_json = main(["readiness", "--json"], stdout=out, stderr=err)
    assert code_json == EXIT_OK
    parsed = json.loads(out.getvalue())
    assert parsed["total_criteria"] == 25

    out_strict = io.StringIO()
    code_strict = main(["readiness", "--strict"], stdout=out_strict, stderr=io.StringIO())
    if parsed["verdict"] == ReadinessVerdict.FREEZE_NOT_AUTHORIZED.value:
        assert code_strict == EXIT_EPISTEMIC_OR_GATE_REJECTED
    else:
        assert code_strict == EXIT_OK

    # 2a. readiness --strict com backend apenas por presença de símbolos -> exit 2 (FREEZE_NOT_AUTHORIZED)
    symbols_only_svc = RealityCompilerService(backend=_ReadyStubBackend())
    out_symbols_only = io.StringIO()
    code_symbols_only = main(
        ["readiness", "--json", "--strict"],
        service=symbols_only_svc,
        stdout=out_symbols_only,
        stderr=io.StringIO(),
    )
    assert code_symbols_only == EXIT_EPISTEMIC_OR_GATE_REJECTED
    symbols_only_payload = json.loads(out_symbols_only.getvalue())
    assert symbols_only_payload["verdict"] == ReadinessVerdict.FREEZE_NOT_AUTHORIZED.value
    assert symbols_only_payload["passed_criteria"] == 0
    assert symbols_only_payload["implemented_criteria_count"] == 25

    # 2b. readiness --strict com backend completo + evidência assinada -> exit 0 (READY_FOR_REVIEW)
    ready_svc = RealityCompilerService(
        backend=_ReadyStubBackend(),
        evidence=_build_complete_evidence_bundle(include_external_review=True),
    )
    out_ready = io.StringIO()
    code_ready = main(
        ["readiness", "--json", "--strict"],
        service=ready_svc,
        stdout=out_ready,
        stderr=io.StringIO(),
    )
    assert code_ready == EXIT_OK
    ready_payload = json.loads(out_ready.getvalue())
    assert ready_payload["verdict"] == ReadinessVerdict.READY_FOR_REVIEW.value
    assert ready_payload["passed_criteria"] == 25

    # 3. ingest (stdin '-' válido -> 0; sintético -> 2)
    valid_obs = json.dumps(
        {
            "source_id": "cli-sensor-01",
            "epistemic_category": "OBSERVATION",
            "is_synthetic": False,
            "payload": {"temp_k": 298.15},
        }
    )
    out_ing = io.StringIO()
    assert (
        main(["ingest", "--payload", "-"], stdin=io.StringIO(valid_obs), stdout=out_ing) == EXIT_OK
    )
    assert len(json.loads(out_ing.getvalue())["raw_digest_sha256"]) == 64

    syn_obs = json.dumps(
        {
            "source_id": "cli-sim-01",
            "epistemic_category": "OBSERVATION",
            "is_synthetic": True,
            "payload": {"temp_k": 298.15},
        }
    )
    err_ing = io.StringIO()
    assert (
        main(["ingest", "--payload", syn_obs], stdout=io.StringIO(), stderr=err_ing)
        == EXIT_EPISTEMIC_OR_GATE_REJECTED
    )
    assert json.loads(err_ing.getvalue())["error"]["code"] == "SYNTHETIC_OBSERVATION_BLOCKED"

    # 4. validate-hypothesis (válido -> 0; vazio -> 2)
    valid_hyp = json.dumps(
        {
            "hypothesis_id": "cli-hyp-1",
            "statement": "F = m * a",
            "falsification_criteria": ["Desvio > 5% em dinamômetro calibrado"],
        }
    )
    assert main(["validate-hypothesis", "--payload", valid_hyp], stdout=io.StringIO()) == EXIT_OK

    invalid_hyp = json.dumps(
        {
            "hypothesis_id": "cli-hyp-bad",
            "statement": "sem critério",
            "falsification_criteria": [],
        }
    )
    assert (
        main(
            ["validate-hypothesis", "--payload", invalid_hyp],
            stdout=io.StringIO(),
            stderr=io.StringIO(),
        )
        == EXIT_EPISTEMIC_OR_GATE_REJECTED
    )

    # 5. run-lab (sem subsistema -> 2; com backend completo -> 0)
    out_lab_ok = io.StringIO()
    assert main(["run-lab", "--seed", "99"], service=ready_svc, stdout=out_lab_ok) == EXIT_OK
    assert json.loads(out_lab_ok.getvalue())["seed"] == 99

    if "reality_compiler.evaluation_revision" in parsed["missing_subsystems"]:
        assert (
            main(["run-lab", "--seed", "42"], stdout=io.StringIO(), stderr=io.StringIO())
            == EXIT_EPISTEMIC_OR_GATE_REJECTED
        )
    else:
        out_lab_default = io.StringIO()
        assert main(["run-lab", "--seed", "42"], stdout=out_lab_default) == EXIT_OK
        assert json.loads(out_lab_default.getvalue())["lab_id"] == "RC-LAB-001"

    # 6. Execução real como módulo `python -m reality_compiler.service_cli`
    env = dict(os.environ)
    env["PYTHONPATH"] = _PYTHON_ROOT + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    proc = subprocess.run(
        [sys.executable, "-m", "reality_compiler.service_cli", "readiness", "--json"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=10,
    )
    assert proc.returncode == EXIT_OK
    cli_report = json.loads(proc.stdout)
    assert cli_report["contract_version"] == CONTRACT_VERSION
    assert cli_report["total_criteria"] == 25
    assert cli_report["verdict"] == ReadinessVerdict.FREEZE_NOT_AUTHORIZED.value


def test_export_evidence_cli_compatible_with_arkhe_gate(tmp_path: Path) -> None:
    """Valida subcomando export-evidence com schema estrito compatível com check_reality_compiler_gate.py."""
    # 1. Sem evidência anexada -> IMPLEMENTED / SPECIFICATION_READY, sem external_independent_review
    out_default = io.StringIO()
    code_default = main(
        ["export-evidence"],
        service=RealityCompilerService(backend=_ReadyStubBackend()),
        stdout=out_default,
        stderr=io.StringIO(),
    )
    assert code_default == EXIT_OK
    exported_default = json.loads(out_default.getvalue())
    assert exported_default["schema_version"] == GATE_EVIDENCE_SCHEMA_VERSION
    assert set(exported_default.keys()) == {
        "schema_version",
        "subsystems",
        "invariants",
        "tests",
        "acceptance_criteria",
        "rc_ac21_claims",
    }
    assert len(exported_default["subsystems"]) == 12
    assert len(exported_default["invariants"]) == 16
    assert len(exported_default["tests"]) == 16
    assert len(exported_default["acceptance_criteria"]) == 25
    assert set(exported_default["subsystems"].values()) == {"IMPLEMENTED"}
    assert set(exported_default["acceptance_criteria"].values()) == {"IMPLEMENTED"}

    # 2. Com arquivo --evidence completo e --output -> VERIFIED_IN_SCOPE com chaves estritas do gate
    evidence_input_path = tmp_path / "bundle_input.json"
    evidence_output_path = tmp_path / "gate_evidence.json"
    evidence_input_path.write_text(
        json.dumps(
            _build_complete_evidence_bundle(include_external_review=True).to_dict(),
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    out_verified = io.StringIO()
    code_verified = main(
        [
            "export-evidence",
            "--evidence",
            str(evidence_input_path),
            "--output",
            str(evidence_output_path),
        ],
        service=RealityCompilerService(backend=_ReadyStubBackend()),
        stdout=out_verified,
        stderr=io.StringIO(),
    )
    assert code_verified == EXIT_OK
    assert evidence_output_path.is_file()
    exported_verified = json.loads(evidence_output_path.read_text(encoding="utf-8"))
    assert exported_verified["schema_version"] == GATE_EVIDENCE_SCHEMA_VERSION
    assert set(exported_verified.keys()) == {
        "schema_version",
        "subsystems",
        "invariants",
        "tests",
        "acceptance_criteria",
        "external_independent_review",
        "rc_ac21_claims",
    }
    assert set(exported_verified["subsystems"].values()) == {"VERIFIED_IN_SCOPE"}
    assert set(exported_verified["tests"].values()) == {"VERIFIED_IN_SCOPE"}
    assert set(exported_verified["acceptance_criteria"].values()) == {"VERIFIED_IN_SCOPE"}
    assert set(exported_verified["external_independent_review"].keys()) == {
        "status",
        "reviewer_id",
        "generator_id",
        "artifact_digest",
        "summary",
    }
    assert exported_verified["external_independent_review"]["status"] == "VERIFIED_IN_SCOPE"

    # 3. Execução via módulo `python -m reality_compiler.service_cli export-evidence`
    env = dict(os.environ)
    env["PYTHONPATH"] = _PYTHON_ROOT + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    proc = subprocess.run(
        [sys.executable, "-m", "reality_compiler.service_cli", "export-evidence"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=10,
    )
    assert proc.returncode == EXIT_OK
    cli_exported = json.loads(proc.stdout)
    assert cli_exported["schema_version"] == GATE_EVIDENCE_SCHEMA_VERSION
    assert len(cli_exported["acceptance_criteria"]) == 25


def _raw_http_request(
    host: str,
    port: int,
    raw_request: bytes,
    *,
    shutdown_write: bool = False,
) -> tuple[int, dict[str, Any]]:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        if shutdown_write:
            sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw_response = b"".join(chunks)
    head, _, body = raw_response.partition(b"\r\n\r\n")
    status_line = head.splitlines()[0].decode("ascii")
    status_code = int(status_line.split(" ", 2)[1])
    return status_code, json.loads(body.decode("utf-8"))


async def _asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    body_chunks: tuple[bytes, ...] = (b"",),
    headers: tuple[tuple[bytes, bytes], ...] = (),
) -> tuple[int, dict[str, Any]]:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": list(headers),
        "client": ("127.0.0.1", 12345),
        "server": ("127.0.0.1", 8000),
    }
    chunk_iter = iter(body_chunks)

    async def receive() -> dict[str, Any]:
        try:
            chunk = next(chunk_iter)
            return {"type": "http.request", "body": chunk, "more_body": True}
        except StopIteration:
            return {"type": "http.request", "body": b"", "more_body": False}

    status_code = 0
    response_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
        elif message["type"] == "http.response.body":
            response_chunks.append(message.get("body", b""))

    await app(scope, receive, send)
    return status_code, json.loads(b"".join(response_chunks).decode("utf-8"))


def test_http_server_rejects_negative_content_length_and_oversized_body() -> None:
    """Valida Content-Length < 0 (400), não numérico (400) e max_body_bytes (413) no servidor stdlib."""
    service = RealityCompilerService(backend=_ReadyStubBackend())

    for bad_limit in (0, -1, True):
        with pytest.raises(ValueError, match="max_body_bytes"):
            RealityCompilerHTTPServer(("127.0.0.1", 0), service=service, max_body_bytes=bad_limit)

    with _running_http_server(service, max_body_bytes=256) as server:
        host, port = server.server_address[:2]

        # 1. Content-Length negativo -> 400 INVALID_PAYLOAD
        st_neg, body_neg = _raw_http_request(
            host,
            port,
            (
                f"POST {API_PREFIX}/observations HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Length: -1\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        assert st_neg == 400
        assert body_neg["error"]["code"] == "INVALID_PAYLOAD"

        # 2. Content-Length não numérico -> 400 INVALID_PAYLOAD
        st_nan, body_nan = _raw_http_request(
            host,
            port,
            (
                f"POST {API_PREFIX}/observations HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Length: abc\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        assert st_nan == 400
        assert body_nan["error"]["code"] == "INVALID_PAYLOAD"

        # 3. Content-Length acima de max_body_bytes -> 413 PAYLOAD_TOO_LARGE (sem ler corpo)
        st_413, body_413 = _raw_http_request(
            host,
            port,
            (
                f"POST {API_PREFIX}/observations HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Length: 1024\r\n"
                "Connection: close\r\n\r\n"
            ).encode("ascii"),
        )
        assert st_413 == 413
        assert body_413["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert body_413["error"]["details"] == {
            "content_length": 1024,
            "max_body_bytes": 256,
        }

        # 4. Payload válido dentro do limite -> 201
        st_ok, body_ok = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            {
                "source_id": "sensor-bounded-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"temp_k": 300.0},
            },
        )
        assert st_ok == 201
        assert len(body_ok["raw_digest_sha256"]) == 64


def test_build_fastapi_app_lazy_adapter(monkeypatch: pytest.MonkeyPatch) -> None:
    service = RealityCompilerService(backend=_ReadyStubBackend())

    for bad_limit in (0, -10, True):
        with pytest.raises(ValueError, match="max_body_bytes"):
            build_fastapi_app(service, max_body_bytes=bad_limit)

    # Simula ambiente sem fastapi instalado -> ImportError claro
    real_import_module = importlib.import_module

    def _blocked_fastapi(name: str, package: str | None = None) -> Any:
        if name == "fastapi" or name.startswith("fastapi."):
            raise ImportError("No module named 'fastapi'")
        return real_import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", _blocked_fastapi)
    with pytest.raises(ImportError, match="fastapi"):
        build_fastapi_app(service)

    # Restaura import_module: se fastapi estiver disponível, deve montar roteador dinâmico POST
    monkeypatch.undo()
    if importlib.util.find_spec("fastapi") is not None:
        app = build_fastapi_app(service, max_body_bytes=256)
        paths = {route.path for route in app.routes}
        assert f"{API_PREFIX}/health" in paths
        assert f"{API_PREFIX}/readiness" in paths
        assert f"{API_PREFIX}/{{subpath:path}}" in paths

        # Delegação dinâmica para todas as rotas POST (incluindo /lab/rc-lab-002 antes ausente)
        obs_bytes = json.dumps(
            {
                "source_id": "fastapi-sensor-01",
                "epistemic_category": "OBSERVATION",
                "is_synthetic": False,
                "payload": {"temp_k": 298.15},
            }
        ).encode("utf-8")
        st_obs, body_obs = asyncio.run(
            _asgi_request(
                app,
                "POST",
                f"{API_PREFIX}/observations",
                body_chunks=(obs_bytes,),
                headers=(
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(obs_bytes)).encode("ascii")),
                ),
            )
        )
        assert st_obs == 201
        assert len(body_obs["raw_digest_sha256"]) == 64

        lab2_bytes = json.dumps({"seed": 42, "dimensions": 2}).encode("utf-8")
        st_lab2, body_lab2 = asyncio.run(
            _asgi_request(
                app,
                "POST",
                f"{API_PREFIX}/lab/rc-lab-002",
                body_chunks=(lab2_bytes,),
                headers=(
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(lab2_bytes)).encode("ascii")),
                ),
            )
        )
        assert st_lab2 == 200
        assert body_lab2["lab_id"] == "RC-LAB-002"

        # Rota inexistente -> 404 NOT_FOUND; método não permitido em rota GET -> 405
        st_404, body_404 = asyncio.run(
            _asgi_request(app, "POST", f"{API_PREFIX}/unknown", body_chunks=(b"{}",))
        )
        assert st_404 == 404
        assert body_404["error"]["code"] == "NOT_FOUND"

        st_405, body_405 = asyncio.run(
            _asgi_request(app, "POST", f"{API_PREFIX}/health", body_chunks=(b"{}",))
        )
        assert st_405 == 405
        assert body_405["error"]["code"] == "METHOD_NOT_ALLOWED"

        # Content-Length < 0 e não numérico -> 400 INVALID_PAYLOAD
        st_neg, body_neg = asyncio.run(
            _asgi_request(
                app,
                "POST",
                f"{API_PREFIX}/observations",
                headers=((b"content-length", b"-1"),),
            )
        )
        assert st_neg == 400
        assert body_neg["error"]["code"] == "INVALID_PAYLOAD"

        st_nan, body_nan = asyncio.run(
            _asgi_request(
                app,
                "POST",
                f"{API_PREFIX}/observations",
                headers=((b"content-length", b"not-an-int"),),
            )
        )
        assert st_nan == 400
        assert body_nan["error"]["code"] == "INVALID_PAYLOAD"

        # Content-Length acima de max_body_bytes -> 413 PAYLOAD_TOO_LARGE
        st_413_hdr, body_413_hdr = asyncio.run(
            _asgi_request(
                app,
                "POST",
                f"{API_PREFIX}/observations",
                headers=((b"content-length", b"512"),),
            )
        )
        assert st_413_hdr == 413
        assert body_413_hdr["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert body_413_hdr["error"]["details"] == {
            "content_length": 512,
            "max_body_bytes": 256,
        }

        # Corpo streamed sem Content-Length excedendo max_body_bytes -> 413 PAYLOAD_TOO_LARGE
        st_413_stream, body_413_stream = asyncio.run(
            _asgi_request(
                app,
                "POST",
                f"{API_PREFIX}/observations",
                body_chunks=(b"a" * 150, b"b" * 150),
            )
        )
        assert st_413_stream == 413
        assert body_413_stream["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert body_413_stream["error"]["details"] == {
            "content_length": 300,
            "max_body_bytes": 256,
        }


def test_canonical_criteria_ids_match_spec() -> None:
    """Teste consumidor fail-closed: garante paridade 1:1 entre service_cli e a spec canônica.

    Verifica ponta-a-ponta (HTTP /readiness e CLI readiness --json) os 16 invariantes
    RC-I01..RC-I16, os 16 testes RC-T001..RC-T016 e os 25 critérios RC-AC01..RC-AC25
    definidos em REALITY-COMPILER-ARCHITECTURE-v0.1-draft.
    """
    from reality_compiler.canonical_ids import (
        ACCEPTANCE_CRITERIA_IDS,
        ACCEPTANCE_CRITERIA_MANIFEST,
        CANONICAL_SPEC_DOCUMENT_ID,
        INVARIANT_IDS,
        INVARIANT_MANIFEST,
        TEST_IDS,
        TEST_MANIFEST,
        canonical_test_ids_for_criterion,
    )

    expected_invariant_ids = tuple(f"RC-I{i:02d}" for i in range(1, 17))
    expected_test_ids = tuple(f"RC-T{i:03d}" for i in range(1, 17))
    expected_criteria_ids = tuple(f"RC-AC{i:02d}" for i in range(1, 26))

    assert INVARIANT_IDS == expected_invariant_ids
    assert TEST_IDS == expected_test_ids
    assert ACCEPTANCE_CRITERIA_IDS == expected_criteria_ids
    assert len(INVARIANT_MANIFEST) == 16
    assert len(TEST_MANIFEST) == 16
    assert len(ACCEPTANCE_CRITERIA_MANIFEST) == 25

    # Paridade 1:1 entre invariantes RC-I01..RC-I16 e testes RC-T001..RC-T016
    for inv_spec, test_spec in zip(INVARIANT_MANIFEST, TEST_MANIFEST, strict=True):
        assert inv_spec.test_id == test_spec.test_id
        assert test_spec.invariant_id == inv_spec.invariant_id

    # Mapa canônico normativo RC-AC01..RC-AC25 -> (statement, invariant_ids, test_ids)
    expected_ac_matrix: dict[str, tuple[str, tuple[str, ...], tuple[str, ...]]] = {
        "RC-AC01": (
            "A IR distingue observações, hipóteses, inferências e predições.",
            ("RC-I01",),
            ("RC-T001",),
        ),
        "RC-AC02": (
            "Cada modelo declara seu domínio e escopo.",
            ("RC-I02", "RC-I15"),
            ("RC-T002", "RC-T015"),
        ),
        "RC-AC03": (
            "Cada afirmação relevante possui proveniência.",
            ("RC-I04",),
            ("RC-T004",),
        ),
        "RC-AC04": (
            "Incertezas relevantes são preservadas.",
            ("RC-I05",),
            ("RC-T005",),
        ),
        "RC-AC05": (
            "A IR suporta extensões isoladas de domínio.",
            ("RC-I13",),
            ("RC-T013",),
        ),
        "RC-AC06": (
            "A tipagem dimensional detecta incompatibilidades.",
            ("RC-I03", "RC-I06"),
            ("RC-T003", "RC-T006"),
        ),
        "RC-AC07": (
            "Relações causais declaram pressupostos.",
            ("RC-I01", "RC-I15"),
            ("RC-T001", "RC-T015"),
        ),
        "RC-AC08": (
            "Modelos concorrentes podem coexistir.",
            ("RC-I07",),
            ("RC-T007",),
        ),
        "RC-AC09": (
            "Transformações possuem contratos semânticos.",
            ("RC-I06",),
            ("RC-T006",),
        ),
        "RC-AC10": (
            "Transformações críticas possuem validação independente.",
            ("RC-I06", "RC-I09"),
            ("RC-T006", "RC-T009"),
        ),
        "RC-AC11": (
            "Aproximações são explicitamente declaradas.",
            ("RC-I14",),
            ("RC-T014",),
        ),
        "RC-AC12": (
            "O sistema distingue simulação e execução física.",
            ("RC-I02", "RC-I11"),
            ("RC-T002", "RC-T011"),
        ),
        "RC-AC13": (
            "Backends declaram suas capacidades e limitações.",
            ("RC-I15", "RC-I16"),
            ("RC-T015", "RC-T016"),
        ),
        "RC-AC14": (
            "O avaliador não depende exclusivamente do gerador.",
            ("RC-I09",),
            ("RC-T009",),
        ),
        "RC-AC15": (
            "Holdouts são protegidos.",
            ("RC-I08",),
            ("RC-T008",),
        ),
        "RC-AC16": (
            "Resultados negativos são preservados.",
            ("RC-I10",),
            ("RC-T010",),
        ),
        "RC-AC17": (
            "Execuções produzem recibos auditáveis.",
            ("RC-I04", "RC-I16"),
            ("RC-T004", "RC-T016"),
        ),
        "RC-AC18": (
            "Artefatos podem ser empacotados para reprodução.",
            ("RC-I16",),
            ("RC-T016",),
        ),
        "RC-AC19": (
            "O histórico de revisões é reconstruível.",
            ("RC-I12",),
            ("RC-T012",),
        ),
        "RC-AC20": (
            "Efeitos externos exigem autorização Arkhe.",
            ("RC-I11",),
            ("RC-T011",),
        ),
        "RC-AC21": (
            "Uma prova formal de compilação não é tratada como prova empírica.",
            ("RC-I03", "RC-I15"),
            ("RC-T003", "RC-T015"),
        ),
        "RC-AC22": (
            "Uma hipótese informacional não é pressuposta pelo Core.",
            ("RC-I02", "RC-I13"),
            ("RC-T002", "RC-T013"),
        ),
        "RC-AC23": (
            "Teorias de consciência são avaliadas como modelos concorrentes.",
            ("RC-I07", "RC-I15"),
            ("RC-T007", "RC-T015"),
        ),
        "RC-AC24": (
            "Ciclos recursivos exigem avaliações independentes.",
            ("RC-I09", "RC-I12"),
            ("RC-T009", "RC-T012"),
        ),
        "RC-AC25": (
            "O sistema pode rejeitar uma hipótese sem perder sua proveniência.",
            ("RC-I04", "RC-I10"),
            ("RC-T004", "RC-T010"),
        ),
    }

    service = RealityCompilerService(backend=_ReadyStubBackend())
    with _running_http_server(service) as server:
        status, http_readiness = _http_json(server.base_url, "GET", f"{API_PREFIX}/readiness")
        assert status == 200

    cli_out = io.StringIO()
    cli_code = main(["readiness", "--json"], service=service, stdout=cli_out, stderr=io.StringIO())
    assert cli_code == EXIT_OK
    cli_readiness = json.loads(cli_out.getvalue())

    for report in (http_readiness, cli_readiness):
        assert report["canonical_spec_document_id"] == CANONICAL_SPEC_DOCUMENT_ID
        assert tuple(report["canonical_invariant_ids"]) == expected_invariant_ids
        assert tuple(report["canonical_test_ids"]) == expected_test_ids
        assert tuple(report["canonical_criteria_ids"]) == expected_criteria_ids
        assert len(report["checks"]) == 25

        for chk in report["checks"]:
            cid = chk["criterion_id"]
            expected_stmt, expected_invs, expected_tests = expected_ac_matrix[cid]
            assert chk["title"] == expected_stmt
            assert tuple(chk["invariant_ids"]) == expected_invs
            assert tuple(chk["test_ids"]) == expected_tests
            assert canonical_test_ids_for_criterion(cid) == expected_tests


def test_http_and_cli_reject_nan_infinity_and_duplicate_json_keys(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: HTTP e CLI rejeitam NaN/Infinity e chaves duplicadas."""
    adversarial_observation_payloads: list[tuple[str, str]] = [
        (
            "nan",
            '{"source_id":"sensor-01","epistemic_category":"OBSERVATION",'
            '"is_synthetic":false,"payload":{"x":NaN}}',
        ),
        (
            "infinity",
            '{"source_id":"sensor-01","epistemic_category":"OBSERVATION",'
            '"is_synthetic":false,"payload":{"x":Infinity}}',
        ),
        (
            "neg_infinity",
            '{"source_id":"sensor-01","epistemic_category":"OBSERVATION",'
            '"is_synthetic":false,"payload":{"x":-Infinity}}',
        ),
        (
            "duplicate_root_key",
            '{"source_id":"sensor-01","source_id":"sensor-02",'
            '"epistemic_category":"OBSERVATION","is_synthetic":false,"payload":{"x":1.0}}',
        ),
        (
            "duplicate_nested_key",
            '{"source_id":"sensor-01","epistemic_category":"OBSERVATION",'
            '"is_synthetic":false,"payload":{"x":1.0,"x":2.0}}',
        ),
        (
            "duplicate_nfc_key",
            '{"source_id":"sensor-01","epistemic_category":"OBSERVATION",'
            '"is_synthetic":false,"payload":{"\\u00e9":1.0,"e\\u0301":2.0}}',
        ),
    ]

    # 1. Superfície HTTP stdlib: POST /reality-compiler/v1/observations -> 400 INVALID_JSON
    service = RealityCompilerService()
    with _running_http_server(service) as server:
        for label, raw_json in adversarial_observation_payloads:
            status, body = _http_json(
                server.base_url,
                "POST",
                f"{API_PREFIX}/observations",
                raw_bytes=raw_json.encode("utf-8"),
            )
            assert status == 400, f"HTTP deveria rejeitar {label} com 400"
            assert body["error"]["code"] == "INVALID_JSON", f"HTTP código inesperado para {label}"

    # 2. CLI _load_cli_payload (inline e stdin) e comando `ingest` -> InvalidPayloadError / exit 2
    for label, raw_json in adversarial_observation_payloads:
        with pytest.raises(InvalidPayloadError, match="FAIL_CLOSED") as exc_info:
            _load_cli_payload(raw_json, io.StringIO(""))
        assert exc_info.value.error_code == "INVALID_PAYLOAD", f"CLI inline {label}"

        with pytest.raises(InvalidPayloadError, match="FAIL_CLOSED") as exc_stdin:
            _load_cli_payload("-", io.StringIO(raw_json))
        assert exc_stdin.value.error_code == "INVALID_PAYLOAD", f"CLI stdin {label}"

        stderr_buf = io.StringIO()
        exit_code = main(
            ["ingest", "--payload", raw_json],
            service=service,
            stdout=io.StringIO(),
            stderr=stderr_buf,
        )
        assert exit_code == EXIT_EPISTEMIC_OR_GATE_REJECTED, f"CLI ingest {label}"
        assert json.loads(stderr_buf.getvalue())["error"]["code"] == "INVALID_PAYLOAD"

    # 3. CLI _load_evidence_file e comando `readiness --evidence` -> InvalidPayloadError / exit 2
    adversarial_evidence_payloads: list[tuple[str, str]] = [
        ("evidence_nan", '{"rc_lab_001":{"seed":NaN}}'),
        ("evidence_infinity", '{"rc_lab_001":{"seed":Infinity}}'),
        ("evidence_neg_infinity", '{"rc_lab_001":{"seed":-Infinity}}'),
        (
            "evidence_duplicate_root",
            '{"test_executions":[],"test_executions":[]}',
        ),
        (
            "evidence_duplicate_nested",
            '{"rc_lab_001":{"seed":42,"seed":99}}',
        ),
    ]
    for label, raw_json in adversarial_evidence_payloads:
        ev_file = tmp_path / f"{label}.json"
        ev_file.write_text(raw_json, encoding="utf-8")

        with pytest.raises(InvalidPayloadError, match="FAIL_CLOSED") as exc_ev:
            _load_evidence_file(ev_file)
        assert exc_ev.value.error_code == "INVALID_PAYLOAD", f"_load_evidence_file {label}"

        stderr_ev = io.StringIO()
        exit_code = main(
            ["readiness", "--evidence", str(ev_file)],
            service=service,
            stdout=io.StringIO(),
            stderr=stderr_ev,
        )
        assert exit_code == EXIT_EPISTEMIC_OR_GATE_REJECTED, f"CLI readiness {label}"
        assert json.loads(stderr_ev.getvalue())["error"]["code"] == "INVALID_PAYLOAD"


def test_evidence_bundle_from_mapping_rejects_unknown_keys_fail_closed(tmp_path: Path) -> None:
    """Teste consumidor fail-closed: EvidenceBundleInput.from_mapping rejeita chaves desconhecidas."""
    valid_bundle_dict = _build_complete_evidence_bundle(include_external_review=True).to_dict()
    parsed_valid = EvidenceBundleInput.from_mapping(valid_bundle_dict)
    assert len(parsed_valid.test_executions) == 16

    # 1. Chave desconhecida na raiz
    bad_root = dict(valid_bundle_dict)
    bad_root["unexpected_root_flag"] = True
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*unexpected_root_flag",
    ):
        EvidenceBundleInput.from_mapping(bad_root)

    # 2. Chave desconhecida em item de test_executions (formato lista)
    bad_test_list = dict(valid_bundle_dict)
    mutated_execs = [dict(item) for item in valid_bundle_dict["test_executions"]]
    mutated_execs[0]["injected_exec_key"] = "bypass"
    bad_test_list["test_executions"] = mutated_execs
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*injected_exec_key",
    ):
        EvidenceBundleInput.from_mapping(bad_test_list)

    # 3. Chave desconhecida em item de test_executions (formato mapping)
    bad_test_map = {
        "test_executions": {
            "RC-T001": {
                "invariant_id": "RC-I01",
                "positive_evidence": ["ok"],
                "negative_evidence": ["ok"],
                "evidence_digest_sha256": "a" * 64,
                "injected_map_key": 123,
            }
        }
    }
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*injected_map_key",
    ):
        EvidenceBundleInput.from_mapping(bad_test_map)

    # 4. Chave desconhecida em rc_lab_001
    bad_lab = dict(valid_bundle_dict)
    bad_lab["rc_lab_001"] = {**valid_bundle_dict["rc_lab_001"], "unexpected_lab_key": "x"}
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*unexpected_lab_key",
    ):
        EvidenceBundleInput.from_mapping(bad_lab)

    # 5. Chave desconhecida em external_independent_review
    bad_review = dict(valid_bundle_dict)
    bad_review["external_independent_review"] = {
        **valid_bundle_dict["external_independent_review"],
        "unexpected_review_key": "x",
    }
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*unexpected_review_key",
    ):
        EvidenceBundleInput.from_mapping(bad_review)

    # 6. Chave desconhecida em rc_ac21_claims[*]
    bad_claims = dict(valid_bundle_dict)
    bad_claims["rc_ac21_claims"] = [{"claim_id": "c-1", "unexpected_claim_key": "x"}]
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*unexpected_claim_key",
    ):
        EvidenceBundleInput.from_mapping(bad_claims)

    # 7. Via _load_evidence_file (entrada externa por arquivo JSON)
    bad_file = tmp_path / "unknown_key_bundle.json"
    bad_file.write_text(json.dumps(bad_root, ensure_ascii=False), encoding="utf-8")
    with pytest.raises(
        InvalidPayloadError,
        match=r"FAIL_CLOSED: chaves desconhecidas proibidas.*unexpected_root_flag",
    ):
        _load_evidence_file(bad_file)


def test_loads_strict_json_object_fail_closed() -> None:
    """`loads_strict_json_object` rejeita NaN/Infinity, duplicatas/NFC e raízes não-objeto."""
    from reality_compiler.canonical_ids import loads_strict_json_object

    assert loads_strict_json_object('{"ok": true, "nested": {"x": 1.5}}') == {
        "ok": True,
        "nested": {"x": 1.5},
    }

    for bad_non_finite in (
        '{"v": NaN}',
        '{"v": Infinity}',
        '{"v": -Infinity}',
        '{"nested": {"v": NaN}}',
    ):
        with pytest.raises(ValueError, match="não finito"):
            loads_strict_json_object(bad_non_finite)

    for bad_dup in (
        '{"a": 1, "a": 2}',
        '{"outer": {"k": 1, "k": 2}}',
    ):
        with pytest.raises(ValueError, match="duplicada"):
            loads_strict_json_object(bad_dup)

    # Colisão Unicode pós-NFC: U+00E9 ("é") vs "e" + U+0301
    nfc_collision = '{"caf\u00e9": 1, "cafe\u0301": 2}'
    with pytest.raises(ValueError, match="colisão NFC"):
        loads_strict_json_object(nfc_collision)

    for non_obj in ("[1, 2, 3]", "42", '"texto"', "true", "null"):
        with pytest.raises(ValueError, match="objeto JSON na raiz"):
            loads_strict_json_object(non_obj)

    with pytest.raises(ValueError, match="inválido"):
        loads_strict_json_object("{malformed")

    with pytest.raises(ValueError, match="string JSON"):
        loads_strict_json_object(123)  # type: ignore[arg-type]


def test_service_cli_http_and_cli_reject_strict_json_violations(tmp_path: Path) -> None:
    """HTTP, CLI --payload e CLI --evidence bloqueiam NaN/Infinity, duplicatas/NFC e chaves extras."""
    service = RealityCompilerService()
    with _running_http_server(service) as server:
        for raw_payload in (
            b'{"origin": "sensor", "x": NaN}',
            b'{"origin": "sensor", "x": Infinity}',
            b'{"origin": "sensor", "origin": "experiment"}',
            '{"caf\u00e9": 1, "cafe\u0301": 2}'.encode(),
            b"[1, 2, 3]",
        ):
            status, body = _http_json(
                server.base_url,
                "POST",
                f"{API_PREFIX}/observations",
                raw_bytes=raw_payload,
            )
            assert status == 400
            assert body["error"]["code"] == "INVALID_JSON"

    # CLI ingest --payload rejeita NaN, duplicatas e raízes não-objeto
    for cli_raw in (
        '{"origin": "sensor", "value": NaN}',
        '{"origin": "sensor", "origin": "experiment"}',
        '{"caf\u00e9": 1, "cafe\u0301": 2}',
        '["not-an-object"]',
    ):
        err_stream = io.StringIO()
        code = main(
            ["ingest", "--payload", cli_raw],
            service=service,
            stdout=io.StringIO(),
            stderr=err_stream,
        )
        assert code == EXIT_EPISTEMIC_OR_GATE_REJECTED
        assert json.loads(err_stream.getvalue())["error"]["code"] == "INVALID_PAYLOAD"

    # CLI readiness --evidence rejeita arquivo com chave duplicada ou chave desconhecida
    for name, content in (
        ("dup.json", '{"bundle_digest_sha256": "a", "bundle_digest_sha256": "b"}'),
        ("nan.json", '{"rc_lab_001": {"seed": NaN}}'),
        ("unknown.json", '{"extra_injected_key": true}'),
    ):
        ev_file = tmp_path / name
        ev_file.write_text(content, encoding="utf-8")
        err_ev = io.StringIO()
        code_ev = main(
            ["readiness", "--json", "--evidence", str(ev_file)],
            service=service,
            stdout=io.StringIO(),
            stderr=err_ev,
        )
        assert code_ev == EXIT_EPISTEMIC_OR_GATE_REJECTED
        assert json.loads(err_ev.getvalue())["error"]["code"] == "INVALID_PAYLOAD"


def test_evidence_bundle_input_from_mapping_enforces_closed_allowlists() -> None:
    """`EvidenceBundleInput.from_mapping` impõe schema fechado em raiz e subobjetos."""
    valid_bundle = _build_complete_evidence_bundle(include_external_review=True)
    roundtripped = EvidenceBundleInput.from_mapping(valid_bundle.to_dict())
    assert len(roundtripped.test_executions) == len(valid_bundle.test_executions)
    assert roundtripped.rc_lab_001 == valid_bundle.rc_lab_001
    assert roundtripped.external_independent_review == valid_bundle.external_independent_review

    # Também aceita `test_executions` em formato Mapping com chaves válidas
    first_test = valid_bundle.test_executions[0].to_dict()
    tid = first_test["test_id"]
    mapping_bundle = EvidenceBundleInput.from_mapping({"test_executions": {tid: first_test}})
    assert len(mapping_bundle.test_executions) == 1

    # Rejeita chaves desconhecidas na raiz
    bad_top = valid_bundle.to_dict()
    bad_top["unexpected_top_key"] = "spoof"
    with pytest.raises(InvalidPayloadError, match="unexpected_top_key"):
        EvidenceBundleInput.from_mapping(bad_top)

    # Rejeita chaves desconhecidas em test_executions (lista)
    bad_test_list = valid_bundle.to_dict()
    bad_test_list["test_executions"][0]["injected"] = True
    with pytest.raises(InvalidPayloadError, match="injected"):
        EvidenceBundleInput.from_mapping(bad_test_list)

    # Rejeita chaves desconhecidas em test_executions (mapping)
    bad_test_entry = dict(first_test)
    bad_test_entry["injected_map"] = 1
    with pytest.raises(InvalidPayloadError, match="injected_map"):
        EvidenceBundleInput.from_mapping({"test_executions": {tid: bad_test_entry}})

    # Rejeita chaves desconhecidas em rc_lab_001
    bad_lab = valid_bundle.to_dict()
    bad_lab["rc_lab_001"]["extra_lab_field"] = 99
    with pytest.raises(InvalidPayloadError, match="extra_lab_field"):
        EvidenceBundleInput.from_mapping(bad_lab)

    # Rejeita chaves desconhecidas em external_independent_review
    bad_rev = valid_bundle.to_dict()
    bad_rev["external_independent_review"]["spoofed_reviewer_flag"] = True
    with pytest.raises(InvalidPayloadError, match="spoofed_reviewer_flag"):
        EvidenceBundleInput.from_mapping(bad_rev)

    # Rejeita chaves desconhecidas em rc_ac21_claims
    bad_claim = valid_bundle.to_dict()
    bad_claim["rc_ac21_claims"] = [
        {
            "claim_id": "c-1",
            "proof_kind": "FORMAL_SOFTWARE_PROOF_ONLY",
            "claimed_validity": "MATHEMATICAL_VALIDITY",
            "provenance": "lean4",
            "tau_status": "HOLD",
            "attestation_digest": "a" * 64,
            "lesion_mode": "NONE",
            "unknown_claim_key": "x",
        }
    ]
    with pytest.raises(InvalidPayloadError, match="unknown_claim_key"):
        EvidenceBundleInput.from_mapping(bad_claim)


def test_reality_compiler_domain_modules_reject_non_strict_jcs_json() -> None:
    """`ir_contracts`, `hardware_rd_maturity` e `emw_thz_contracts` rejeitam JSON não estrito."""
    from reality_compiler.emw_thz_contracts import (
        REMON_2026_MMPA_NUMERICAL_ENVELOPE,
        EmwAcquisitionBackend,
        EmwOperatingMode,
        EmwThzPcmAistArtifact,
        PcmAistPhaseState,
    )
    from reality_compiler.hardware_rd_maturity import (
        HardwareRdDomain,
        HardwareRdEvidenceArtifact,
        HardwareRdMaturityState,
        HardwareRdSchemaValidationError,
    )
    from reality_compiler.ir_contracts import (
        DataOrigin,
        EpistemicCategory,
        EpistemicLaunderingError,
        EpistemicMaturity,
        EpistemicNode,
        ExperimentalNanophotonicsProfile,
        RealityExtension,
        RealityIRGraph,
    )

    # 1. ir_contracts: RealityIRGraph.to_canonical_dict e ExperimentalNanophotonicsProfile
    bad_graph = RealityIRGraph(
        graph_id="g-strict-json",
        active_extensions=frozenset({RealityExtension.CORE}),
        metadata_jcs='{"a": 1, "a": 2}',
    )
    with pytest.raises(ValueError, match="duplicada"):
        bad_graph.to_canonical_dict()

    bad_tier_node = EpistemicNode(
        node_id="n-strict-tier",
        category=EpistemicCategory.MODEL,
        maturity=EpistemicMaturity.IMPLEMENTED,
        extension=RealityExtension.PHYSICAL,
        symbol_type="PhysicalMeasurement",
        payload_jcs='{"x": 1}',
        origin=DataOrigin.SIMULATION,
        is_synthetic=True,
        metadata_jcs='{"evidence_tier": "simulation_only", "evidence_tier": "device_experiment"}',
    )
    with pytest.raises(EpistemicLaunderingError, match="duplicada"):
        ExperimentalNanophotonicsProfile().extract_node_tier(bad_tier_node)

    # 2. hardware_rd_maturity: HardwareRdEvidenceArtifact rejeita NaN e duplicatas/NFC
    for bad_meta in (
        '{"k": NaN}',
        '{"k": 1, "k": 2}',
        '{"caf\u00e9": 1, "cafe\u0301": 2}',
    ):
        with pytest.raises(HardwareRdSchemaValidationError, match="FAIL_CLOSED"):
            HardwareRdEvidenceArtifact(
                artifact_id="hw-strict-1",
                domain=HardwareRdDomain.H01,
                target_state=HardwareRdMaturityState.H0,
                origin=DataOrigin.SIMULATION,
                epistemic_category=EpistemicCategory.MODEL,
                epistemic_maturity=EpistemicMaturity.IMPLEMENTED,
                source_id="src-hw-strict-1",
                metadata_jcs=bad_meta,
            )

    # 3. emw_thz_contracts: EmwThzPcmAistArtifact rejeita NaN e duplicatas/NFC
    for bad_meta in (
        '{"k": Infinity}',
        '{"k": 1, "k": 2}',
        '{"caf\u00e9": 1, "cafe\u0301": 2}',
    ):
        with pytest.raises(ValueError, match="metadata_jcs inválido"):
            EmwThzPcmAistArtifact(
                artifact_id="emw-strict-1",
                mode=EmwOperatingMode.MMPA,
                pcm_phase=PcmAistPhaseState.CRYSTALLINE,
                backend=EmwAcquisitionBackend.CST_FEM,
                origin=DataOrigin.SIMULATION,
                epistemic_category=EpistemicCategory.MODEL,
                maturity=EpistemicMaturity.IMPLEMENTED,
                envelope=REMON_2026_MMPA_NUMERICAL_ENVELOPE,
                source_id="src-emw-strict-1",
                metadata_jcs=bad_meta,
            )


def test_ast_guard_no_direct_json_loads_outside_canonical_ids() -> None:
    """Guarda AST: nenhum módulo de produção em `reality_compiler` chama `json.loads`/`json.load` fora de `canonical_ids.py`."""
    import ast

    pkg_root = Path(__file__).resolve().parents[1]
    violations: list[str] = []
    for py_file in sorted(pkg_root.glob("*.py")):
        if py_file.name == "canonical_ids.py":
            continue
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in {"loads", "load"}
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "json"
            ):
                violations.append(f"{py_file.name}:{node.lineno}: json.{node.func.attr}()")

    assert violations == [], (
        "Chamadas diretas a json.loads/json.load fora de canonical_ids.py detectadas: "
        + ", ".join(violations)
    )


def test_http_rejects_negative_content_length_and_oversized_payload() -> None:
    """HTTP rejeita Content-Length negativo (400) e payload acima do limite (413) fail-closed."""
    assert DEFAULT_MAX_REQUEST_BODY_BYTES == 1_048_576

    service = RealityCompilerService(backend=_ReadyStubBackend())

    # 1. Validação fail-closed de max_body_bytes inválido
    with pytest.raises(ValueError, match="inteiro positivo"):
        RealityCompilerHTTPServer(("127.0.0.1", 0), service=service, max_body_bytes=0)
    with pytest.raises(ValueError, match="inteiro positivo"):
        RealityCompilerHTTPServer(("127.0.0.1", 0), service=service, max_body_bytes=-1)

    with _running_http_server(service, max_body_bytes=256) as server:
        host, port = server.server_address[:2]

        # 2. TCP real com Content-Length negativo -> 400 INVALID_PAYLOAD
        neg_request = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: -5\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        status_neg, body_neg = _raw_http_request(host, port, neg_request)
        assert status_neg == 400
        assert body_neg["error"]["code"] == "INVALID_PAYLOAD"

        # 3. TCP real com Content-Length > max_body_bytes sem enviar corpo -> 413 antes de rfile.read
        oversized_header_request = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 512\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        status_hdr_413, body_hdr_413 = _raw_http_request(host, port, oversized_header_request)
        assert status_hdr_413 == 413
        assert body_hdr_413["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert body_hdr_413["error"]["details"]["content_length"] == 512
        assert body_hdr_413["error"]["details"]["max_body_bytes"] == 256

        # 4. Payload JSON real acima de 256 bytes -> 413 PAYLOAD_TOO_LARGE
        oversized_payload = {
            "source_id": "sensor-oversized",
            "epistemic_category": "OBSERVATION",
            "is_synthetic": False,
            "payload": {"padding": "x" * 400},
        }
        status_413, body_413 = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/observations",
            oversized_payload,
        )
        assert status_413 == 413
        assert body_413["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert body_413["error"]["details"]["max_body_bytes"] == 256

        # 5. Controle positivo: payload válido dentro do limite -> 200
        status_ok, body_ok = _http_json(
            server.base_url,
            "POST",
            f"{API_PREFIX}/lab/rc-lab-001",
            {"seed": 42},
        )
        assert status_ok == 200
        assert body_ok["lab_id"] == "RC-LAB-001"


def test_http_chunked_streaming_enforces_limit_and_rejects_smuggling() -> None:
    """Valida decodificação chunked RFC 9112, teto 413 e bloqueio fail-closed de smuggling/truncamento."""
    service = RealityCompilerService(backend=_ReadyStubBackend())

    # 1. CLI serve --max-body-bytes: padrão, valor customizado e rejeição fail-closed de <= 0
    parser = build_arg_parser()
    assert parser.parse_args(["serve"]).max_body_bytes == DEFAULT_MAX_BODY_BYTES
    assert parser.parse_args(["serve", "--max-body-bytes", "512"]).max_body_bytes == 512

    err_cli = io.StringIO()
    exit_bad_limit = main(
        ["serve", "--max-body-bytes", "0"],
        service=service,
        stdout=io.StringIO(),
        stderr=err_cli,
    )
    assert exit_bad_limit == EXIT_EPISTEMIC_OR_GATE_REJECTED
    assert json.loads(err_cli.getvalue())["error"]["code"] == "INVALID_PAYLOAD"

    # 2. Validação direta de dígitos Unicode (١١) em Content-Length -> 400 INVALID_PAYLOAD
    _, _, unicode_err = _validate_http_framing_headers(
        {"Content-Length": "\u0661\u0661"},
        max_body_bytes=64,
    )
    assert unicode_err is not None
    assert unicode_err.status_code == 400
    assert unicode_err.body["error"]["code"] == "INVALID_PAYLOAD"

    with _running_http_server(service, max_body_bytes=64) as server:
        host, port = server.server_address[:2]

        # 3. Controle positivo: POST /lab/rc-lab-001 com Transfer-Encoding: chunked em múltiplos chunks
        chunked_valid = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
            '5\r\n{"see\r\n'
            '7\r\nd": 99}\r\n'
            "0\r\n"
            "\r\n"
        ).encode("ascii")
        st_chunked, body_chunked = _raw_http_request(host, port, chunked_valid)
        assert st_chunked == 200
        assert body_chunked["lab_id"] == "RC-LAB-001"
        assert body_chunked["seed"] == 99

        # 4a. Transfer-Encoding: CHUNKED (case-insensitive) sem extensão nem trailer -> 200
        chunked_upper = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: CHUNKED\r\n"
            "Connection: close\r\n"
            "\r\n"
            'c\r\n{"seed": 17}\r\n'
            "0\r\n"
            "\r\n"
        ).encode("ascii")
        st_upper, body_upper = _raw_http_request(host, port, chunked_upper)
        assert st_upper == 200
        assert body_upper["seed"] == 17

        # 4b. Extensões de chunk (chunk-ext) e trailers não vazios após 0\r\n -> 400 INVALID_PAYLOAD (fail-closed)
        rejected_ext_or_trailer_cases = (
            b'c;ext=1\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0;ext=1\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Checksum: ok\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nServer-Timing: miss\r\n\r\n',
        )
        for bad_ext_or_trailer in rejected_ext_or_trailer_cases:
            req_ext_or_trailer = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Type: application/json\r\n"
                "Transfer-Encoding: CHUNKED\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii") + bad_ext_or_trailer
            st_rej, body_rej = _raw_http_request(host, port, req_ext_or_trailer)
            assert st_rej == 400
            assert body_rej["error"]["code"] == "INVALID_PAYLOAD"

        # 5. Soma dos chunks acima de max_body_bytes (40 + 40 = 80 > 64) -> 413 PAYLOAD_TOO_LARGE
        chunked_oversized = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
            f"28\r\n{'a' * 40}\r\n"
            f"28\r\n{'b' * 40}\r\n"
            "0\r\n"
            "\r\n"
        ).encode("ascii")
        st_413, body_413 = _raw_http_request(host, port, chunked_oversized)
        assert st_413 == 413
        assert body_413["error"]["code"] == "PAYLOAD_TOO_LARGE"
        assert body_413["error"]["details"] == {
            "content_length": 80,
            "max_body_bytes": 64,
        }

        # 6. CL+TE (HTTP Request Smuggling) -> 400 INVALID_PAYLOAD
        cl_te_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Length: 12\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
            "0\r\n\r\n"
        ).encode("ascii")
        st_cl_te, body_cl_te = _raw_http_request(host, port, cl_te_req)
        assert st_cl_te == 400
        assert body_cl_te["error"]["code"] == "INVALID_PAYLOAD"

        # 7. Múltiplos Content-Length (idênticos e divergentes) -> 400 INVALID_PAYLOAD
        for second_cl in ("12", "13"):
            dup_cl_req = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Length: 12\r\n"
                f"Content-Length: {second_cl}\r\n"
                "Connection: close\r\n"
                "\r\n"
                '{"seed": 99}'
            ).encode("ascii")
            st_dup, body_dup = _raw_http_request(host, port, dup_cl_req)
            assert st_dup == 400
            assert body_dup["error"]["code"] == "INVALID_PAYLOAD"

        # 8. Content-Length não estrito (+11, 1_1, ١١) -> 400 INVALID_PAYLOAD
        for bad_cl in ("+11", "1_1", "\u0661\u0661"):
            bad_cl_req = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                f"Content-Length: {bad_cl}\r\n"
                "Connection: close\r\n"
                "\r\n"
                '{"seed":99}'
            ).encode()
            st_bad_cl, body_bad_cl = _raw_http_request(host, port, bad_cl_req)
            assert st_bad_cl == 400
            assert body_bad_cl["error"]["code"] == "INVALID_PAYLOAD"

        # 9. Corpo truncado em relação ao Content-Length -> 400 INVALID_PAYLOAD
        truncated_cl_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Length: 20\r\n"
            "Connection: close\r\n"
            "\r\n"
            '{"seed": 99}'
        ).encode("ascii")
        st_trunc, body_trunc = _raw_http_request(
            host,
            port,
            truncated_cl_req,
            shutdown_write=True,
        )
        assert st_trunc == 400
        assert body_trunc["error"]["code"] == "INVALID_PAYLOAD"

        # 10. Enquadramento chunked malformado ou truncado -> 400 INVALID_PAYLOAD
        malformed_chunked_cases = (
            (b"ZZ\r\nhello\r\n0\r\n\r\n", False),
            (b"+5\r\nhello\r\n0\r\n\r\n", False),
            (b"5\r\nhelloXX0\r\n\r\n", False),
            (b'5\r\n{"see\r\n', True),
            (b'c\r\n{"seed": 17}\r\n0\r\n', True),
        )
        for bad_chunk_body, close_wr in malformed_chunked_cases:
            bad_chunk_req = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Transfer-Encoding: chunked\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii") + bad_chunk_body
            st_bad_chunk, body_bad_chunk = _raw_http_request(
                host,
                port,
                bad_chunk_req,
                shutdown_write=close_wr,
            )
            assert st_bad_chunk == 400
            assert body_bad_chunk["error"]["code"] == "INVALID_PAYLOAD"

        # 11. Transfer-Encoding duplicado ou não suportado -> 400 INVALID_PAYLOAD
        for bad_te in ("chunked, chunked", "gzip, chunked", "gzip"):
            bad_te_req = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                f"Transfer-Encoding: {bad_te}\r\n"
                "Connection: close\r\n"
                "\r\n"
                "0\r\n\r\n"
            ).encode("ascii")
            st_bad_te, body_bad_te = _raw_http_request(host, port, bad_te_req)
            assert st_bad_te == 400
            assert body_bad_te["error"]["code"] == "INVALID_PAYLOAD"

        # 12. Teto estrito de wire_bytes (total_bytes <= 64, mas wire_bytes > 192) -> 400 INVALID_PAYLOAD
        wire_flood_body = (b"1\r\na\r\n" * 35) + b"0\r\n\r\n"
        wire_flood_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + wire_flood_body
        st_wire, body_wire = _raw_http_request(host, port, wire_flood_req)
        assert st_wire == 400
        assert body_wire["error"]["code"] == "INVALID_PAYLOAD"
        assert (
            body_wire["error"]["details"]["wire_bytes"]
            > body_wire["error"]["details"]["max_wire_bytes"]
        )

    # 13. Teto estrito de _MAX_CHUNK_COUNT (total_bytes e wire_bytes dentro do limite) -> 400 INVALID_PAYLOAD
    with _running_http_server(service, max_body_bytes=16384) as server_many:
        host_many, port_many = server_many.server_address[:2]
        too_many_chunks_body = (b"1\r\na\r\n" * (_MAX_CHUNK_COUNT + 1)) + b"0\r\n\r\n"
        too_many_chunks_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host_many}:{port_many}\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + too_many_chunks_body
        st_many, body_many = _raw_http_request(host_many, port_many, too_many_chunks_req)
        assert st_many == 400
        assert body_many["error"]["code"] == "INVALID_PAYLOAD"
        assert body_many["error"]["details"] == {
            "chunk_count": _MAX_CHUNK_COUNT + 1,
            "max_chunk_count": _MAX_CHUNK_COUNT,
        }


def _extract_service_handle_routes() -> set[tuple[str, str]]:
    """Extrai o conjunto canônico de (method, path) declarado em RealityCompilerService.handle()."""
    service_cli_path = Path(__file__).resolve().parents[1] / "service_cli.py"
    tree = ast.parse(service_cli_path.read_text(encoding="utf-8"), filename=str(service_cli_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "RealityCompilerService":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "handle":
                    for stmt in item.body:
                        if (
                            isinstance(stmt, ast.AnnAssign)
                            and isinstance(stmt.target, ast.Name)
                            and stmt.target.id == "routes"
                            and isinstance(stmt.value, ast.Dict)
                        ):
                            extracted: set[tuple[str, str]] = set()
                            for k_node, v_node in zip(
                                stmt.value.keys, stmt.value.values, strict=True
                            ):
                                assert k_node is not None
                                if isinstance(k_node, ast.JoinedStr):
                                    parts: list[str] = []
                                    for part in k_node.values:
                                        if isinstance(part, ast.Constant) and isinstance(
                                            part.value, str
                                        ):
                                            parts.append(part.value)
                                        elif (
                                            isinstance(part, ast.FormattedValue)
                                            and isinstance(part.value, ast.Name)
                                            and part.value.id == "API_PREFIX"
                                        ):
                                            parts.append(API_PREFIX)
                                    path_str = "".join(parts)
                                else:
                                    assert isinstance(k_node, ast.Constant) and isinstance(
                                        k_node.value, str
                                    )
                                    path_str = k_node.value
                                assert isinstance(v_node, ast.Set)
                                for m_node in v_node.elts:
                                    assert isinstance(m_node, ast.Constant) and isinstance(
                                        m_node.value, str
                                    )
                                    extracted.add((m_node.value.upper(), path_str))
                            return extracted
    raise AssertionError("Tabela `routes` não encontrada em RealityCompilerService.handle()")


def test_fastapi_adapter_route_parity_with_service_handle(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Garante paridade 1:1 de rotas entre build_fastapi_app e RealityCompilerService.handle() e limite 413."""
    service = RealityCompilerService(backend=_ReadyStubBackend())

    class _StubRequest:
        def __init__(self, raw: bytes, headers: Mapping[str, str] | None = None) -> None:
            self._raw = raw
            self.headers = dict(headers) if headers is not None else {}

        async def body(self) -> bytes:
            return self._raw

    class _StubJSONResponse:
        def __init__(self, *, status_code: int, content: dict[str, Any]) -> None:
            self.status_code = status_code
            self.content = content

    class _StubFastAPI:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs
            self.handlers: dict[tuple[str, str], Any] = {}

        def get(self, path: str) -> Any:
            def _decorator(fn: Any) -> Any:
                self.handlers[("GET", path)] = fn
                return fn

            return _decorator

        def post(self, path: str) -> Any:
            def _decorator(fn: Any) -> Any:
                self.handlers[("POST", path)] = fn
                return fn

            return _decorator

    stub_fastapi_mod = types.SimpleNamespace(FastAPI=_StubFastAPI, Request=_StubRequest)
    stub_responses_mod = types.SimpleNamespace(JSONResponse=_StubJSONResponse)

    real_import_module = importlib.import_module

    def _stub_import_module(name: str, package: str | None = None) -> Any:
        if name == "fastapi":
            return stub_fastapi_mod
        if name == "fastapi.responses":
            return stub_responses_mod
        return real_import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", _stub_import_module)

    app = build_fastapi_app(service, max_body_bytes=256)
    expected_routes = _extract_service_handle_routes()
    expected_get_routes = {route for route in expected_routes if route[0] == "GET"}
    expected_post_routes = {route for route in expected_routes if route[0] == "POST"}
    registered_routes = set(app.handlers.keys())

    assert registered_routes == expected_get_routes | {("POST", f"{API_PREFIX}/{{subpath:path}}")}
    assert ("POST", f"{API_PREFIX}/lab/rc-lab-002") in expected_post_routes

    dynamic_post_handler = app.handlers[("POST", f"{API_PREFIX}/{{subpath:path}}")]

    # Todas as rotas POST de RealityCompilerService.handle() devem ser alcançáveis pelo roteador dinâmico (nunca 404)
    for _, post_path in sorted(expected_post_routes):
        subpath = post_path.removeprefix(f"{API_PREFIX}/")
        resp_route = asyncio.run(dynamic_post_handler(subpath, _StubRequest(b"{}")))
        assert resp_route.status_code != 404, f"Rota POST {post_path} não alcançada"

    # Corpo acima de max_body_bytes (mesmo com JSON inválido) -> 413 PAYLOAD_TOO_LARGE antes do decode JSON
    resp_413 = asyncio.run(dynamic_post_handler("lab/rc-lab-002", _StubRequest(b"{" + b"x" * 300)))
    assert resp_413.status_code == 413
    assert resp_413.content["error"]["code"] == "PAYLOAD_TOO_LARGE"
    assert resp_413.content["error"]["details"]["max_body_bytes"] == 256

    # Content-Length negativo no cabeçalho -> 400 INVALID_PAYLOAD
    resp_neg = asyncio.run(
        dynamic_post_handler(
            "lab/rc-lab-002", _StubRequest(b"{}", headers={"Content-Length": "-5"})
        )
    )
    assert resp_neg.status_code == 400
    assert resp_neg.content["error"]["code"] == "INVALID_PAYLOAD"

    # Delegação válida de /lab/rc-lab-002 para RealityCompilerService.handle()
    resp_valid = asyncio.run(
        dynamic_post_handler("lab/rc-lab-002", _StubRequest(b'{"seed": 7, "dimensions": 2}'))
    )
    assert resp_valid.status_code in {200, 503}
    if resp_valid.status_code == 200:
        assert resp_valid.content["lab_id"] == "RC-LAB-002"
    else:
        assert resp_valid.content["error"]["code"] == "SUBSYSTEM_UNAVAILABLE"


def _raw_http_request_with_half_close(
    host: str,
    port: int,
    raw_request: bytes,
) -> tuple[int, dict[str, Any]]:
    with socket.create_connection((host, port), timeout=5.0) as sock:
        sock.sendall(raw_request)
        sock.shutdown(socket.SHUT_WR)
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    raw_response = b"".join(chunks)
    head, _, body = raw_response.partition(b"\r\n\r\n")
    status_line = head.splitlines()[0].decode("ascii")
    status_code = int(status_line.split(" ", 2)[1])
    return status_code, json.loads(body.decode("utf-8"))


def test_http_rejects_smuggling_non_rfc_content_length_and_truncated_body(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Valida enquadramento HTTP RFC 9112 fail-closed (stdlib TCP real, FastAPI/ASGI e CLI serve)."""
    service = RealityCompilerService(backend=_ReadyStubBackend())
    valid_body = b'{"seed":42}'
    assert len(valid_body) == 11

    with _running_http_server(service, max_body_bytes=256) as server:
        host, port = server.server_address[:2]

        # 1. Controle positivo: Content-Length: 11 + {"seed":42} -> 200 OK
        pos_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 11\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + valid_body
        st_pos, body_pos = _raw_http_request(host, port, pos_req)
        assert st_pos == 200
        assert body_pos["lab_id"] == "RC-LAB-001"
        assert body_pos["seed"] == 42

        # 2. Múltiplos Content-Length (11 + 100 e 11 + 999999999) -> 400 INVALID_PAYLOAD
        for second_cl in ("100", "999999999"):
            dup_req = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Type: application/json\r\n"
                "Content-Length: 11\r\n"
                f"Content-Length: {second_cl}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode("ascii") + valid_body
            st_dup, body_dup = _raw_http_request(host, port, dup_req)
            assert st_dup == 400, f"Dup CL 11+{second_cl} deve retornar 400"
            assert body_dup["error"]["code"] == "INVALID_PAYLOAD"

        # 3a. Transfer-Encoding: chunked isolado no servidor stdlib -> decodificado via RFC 9112 (200 OK)
        chunked_only_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
            "b\r\n"
            '{"seed":42}\r\n'
            "0\r\n"
            "\r\n"
        ).encode("ascii")
        st_te, body_te = _raw_http_request(host, port, chunked_only_req)
        assert st_te == 200
        assert body_te["lab_id"] == "RC-LAB-001"
        assert body_te["seed"] == 42

        # 3b. CL+TE (Transfer-Encoding: chunked + Content-Length) no servidor stdlib -> 400 INVALID_PAYLOAD
        cl_te_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 11\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + valid_body
        st_cl_te, body_cl_te = _raw_http_request(host, port, cl_te_req)
        assert st_cl_te == 400
        assert body_cl_te["error"]["code"] == "INVALID_PAYLOAD"

        # 4. Content-Length fora de ^[0-9]+$ ASCII (+11, 1_1, ١١, espaços internos, vírgulas) -> 400 INVALID_PAYLOAD
        for bad_cl in ("+11", "1_1", "١١", "1 1", "11, 11"):
            bad_cl_req = (
                f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
                f"Host: {host}:{port}\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {bad_cl}\r\n"
                "Connection: close\r\n"
                "\r\n"
            ).encode() + valid_body
            st_bad_cl, body_bad_cl = _raw_http_request(host, port, bad_cl_req)
            assert st_bad_cl == 400, f"Content-Length inválido {bad_cl!r} deve retornar 400"
            assert body_bad_cl["error"]["code"] == "INVALID_PAYLOAD"

        # 5. Corpo truncado (Content-Length: 20 com 11 bytes + SHUT_WR) -> 400 INVALID_PAYLOAD
        truncated_req = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Content-Length: 20\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii") + valid_body
        st_trunc, body_trunc = _raw_http_request_with_half_close(host, port, truncated_req)
        assert st_trunc == 400
        assert body_trunc["error"]["code"] == "INVALID_PAYLOAD"
        assert body_trunc["error"]["details"] == {
            "content_length": 20,
            "received_bytes": 11,
        }

    # 6. Mock ASGI/FastAPI: valida paridade de rejeição RFC 9112 no build_fastapi_app._dispatch_post
    class _MultiHeaders:
        def __init__(self, pairs: list[tuple[str, str]]) -> None:
            self._pairs = list(pairs)

        def getlist(self, key: str) -> list[str]:
            lower = key.lower()
            return [v for k, v in self._pairs if k.lower() == lower]

        def __iter__(self) -> Iterator[tuple[str, str]]:
            return iter(self._pairs)

    class _MockAsgiRequest:
        def __init__(self, raw: bytes, header_pairs: list[tuple[str, str]]) -> None:
            self._raw = raw
            self.headers = _MultiHeaders(header_pairs)

        async def body(self) -> bytes:
            return self._raw

    class _MockJSONResponse:
        def __init__(self, *, status_code: int, content: dict[str, Any]) -> None:
            self.status_code = status_code
            self.content = content

    class _MockFastAPI:
        def __init__(self, **kwargs: Any) -> None:
            self.handlers: dict[tuple[str, str], Any] = {}

        def get(self, path: str) -> Any:
            def _decorator(fn: Any) -> Any:
                self.handlers[("GET", path)] = fn
                return fn

            return _decorator

        def post(self, path: str) -> Any:
            def _decorator(fn: Any) -> Any:
                self.handlers[("POST", path)] = fn
                return fn

            return _decorator

    real_import_module = importlib.import_module
    mock_fastapi_mod = types.SimpleNamespace(FastAPI=_MockFastAPI, Request=_MockAsgiRequest)
    mock_responses_mod = types.SimpleNamespace(JSONResponse=_MockJSONResponse)

    def _mock_import_module(name: str, package: str | None = None) -> Any:
        if name == "fastapi":
            return mock_fastapi_mod
        if name == "fastapi.responses":
            return mock_responses_mod
        return real_import_module(name, package)

    monkeypatch.setattr(importlib, "import_module", _mock_import_module)
    mock_app = build_fastapi_app(service, max_body_bytes=256)
    post_handler = mock_app.handlers[("POST", f"{API_PREFIX}/{{subpath:path}}")]

    # FastAPI: múltiplos Content-Length -> 400 INVALID_PAYLOAD
    for second_cl in ("100", "999999999"):
        resp_dup = asyncio.run(
            post_handler(
                "lab/rc-lab-001",
                _MockAsgiRequest(
                    valid_body,
                    [("Content-Length", "11"), ("Content-Length", second_cl)],
                ),
            )
        )
        assert resp_dup.status_code == 400
        assert resp_dup.content["error"]["code"] == "INVALID_PAYLOAD"

    # FastAPI: CL+TE -> 400 INVALID_PAYLOAD
    resp_cl_te = asyncio.run(
        post_handler(
            "lab/rc-lab-001",
            _MockAsgiRequest(
                valid_body,
                [("Content-Length", "11"), ("Transfer-Encoding", "chunked")],
            ),
        )
    )
    assert resp_cl_te.status_code == 400
    assert resp_cl_te.content["error"]["code"] == "INVALID_PAYLOAD"

    # FastAPI: Transfer-Encoding: chunked isolado é aceito (decodificado pelo servidor ASGI) -> 200 OK
    resp_chunked_ok = asyncio.run(
        post_handler(
            "lab/rc-lab-001",
            _MockAsgiRequest(valid_body, [("Transfer-Encoding", "chunked")]),
        )
    )
    assert resp_chunked_ok.status_code == 200
    assert resp_chunked_ok.content["lab_id"] == "RC-LAB-001"

    # FastAPI: Content-Length não-RFC (+11, 1_1, ١١, 1 1, 11, 11) -> 400 INVALID_PAYLOAD
    for bad_cl in ("+11", "1_1", "١١", "1 1", "11, 11"):
        resp_bad = asyncio.run(
            post_handler(
                "lab/rc-lab-001",
                _MockAsgiRequest(valid_body, [("Content-Length", bad_cl)]),
            )
        )
        assert resp_bad.status_code == 400, f"FastAPI Content-Length {bad_cl!r} deve retornar 400"
        assert resp_bad.content["error"]["code"] == "INVALID_PAYLOAD"

    # FastAPI: corpo truncado (Content-Length: 20 com 11 bytes) -> 400 INVALID_PAYLOAD
    resp_trunc = asyncio.run(
        post_handler(
            "lab/rc-lab-001",
            _MockAsgiRequest(valid_body, [("Content-Length", "20")]),
        )
    )
    assert resp_trunc.status_code == 400
    assert resp_trunc.content["error"]["code"] == "INVALID_PAYLOAD"

    # FastAPI: controle positivo -> 200 OK
    resp_ok = asyncio.run(
        post_handler(
            "lab/rc-lab-001",
            _MockAsgiRequest(valid_body, [("Content-Length", "11")]),
        )
    )
    assert resp_ok.status_code == 200
    assert resp_ok.content["lab_id"] == "RC-LAB-001"

    # 7. CLI serve --max-body-bytes: aceita inteiro positivo e rejeita 0 / negativo / não inteiro com exit code 2
    parsed_args = build_arg_parser().parse_args(["serve", "--max-body-bytes", "1024"])
    assert parsed_args.command == "serve"
    assert parsed_args.max_body_bytes == 1024

    with pytest.raises(SystemExit) as exc_non_int:
        build_arg_parser().parse_args(["serve", "--max-body-bytes", "abc"])
    assert exc_non_int.value.code == 2

    for invalid_flag_val in ("0", "-1"):
        err_stream = io.StringIO()
        exit_code = main(
            ["serve", "--max-body-bytes", invalid_flag_val],
            service=service,
            stdout=io.StringIO(),
            stderr=err_stream,
        )
        assert exit_code == EXIT_EPISTEMIC_OR_GATE_REJECTED
        assert json.loads(err_stream.getvalue())["error"]["code"] == "INVALID_PAYLOAD"

    env = dict(os.environ)
    env["PYTHONPATH"] = _PYTHON_ROOT + (
        os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else ""
    )
    proc_bad_limit = subprocess.run(
        [sys.executable, "-m", "reality_compiler.service_cli", "serve", "--max-body-bytes", "0"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
        timeout=10,
    )
    assert proc_bad_limit.returncode == 2


def test_http_server_rejects_chunked_wire_amplification_and_ctl_bytes() -> None:
    """Valida teto de bytes no fio, limite de chunks e rejeição de CTL/RFC 9110-9112 via TCP real."""
    service = RealityCompilerService(backend=_ReadyStubBackend())

    def _chunked_req(host: str, port: int, chunked_body: bytes) -> bytes:
        header = (
            f"POST {API_PREFIX}/lab/rc-lab-001 HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Content-Type: application/json\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("ascii")
        return header + chunked_body

    with _running_http_server(service, max_body_bytes=64) as server:
        host, port = server.server_address[:2]

        # 1. Controle positivo: corpo chunked válido sem extensões nem trailers -> 200 OK
        valid_chunked = b'c\r\n{"seed": 23}\r\n0\r\n\r\n'
        st_ok, body_ok = _raw_http_request(host, port, _chunked_req(host, port, valid_chunked))
        assert st_ok == 200
        assert body_ok["lab_id"] == "RC-LAB-001"
        assert body_ok["seed"] == 23

        # 2. Vetor TCP wire_amplification via extensões de chunk -> 400 INVALID_PAYLOAD (fail-closed)
        ext_pad = b"a" * 600
        amp_chunks = b"".join(
            b"1;pad=" + ext_pad + b"\r\n" + ch.to_bytes(1, "big") + b"\r\n" for ch in b'{"seed": 7}'
        )
        st_amp_ext, body_amp_ext = _raw_http_request(
            host, port, _chunked_req(host, port, amp_chunks + b"0\r\n\r\n")
        )
        assert st_amp_ext == 400
        assert body_amp_ext["error"]["code"] == "INVALID_PAYLOAD"

        # 3. Vetor TCP wire_amplification via trailers -> 400 INVALID_PAYLOAD (fail-closed)
        amp_trailers = (
            b'c\r\n{"seed": 17}\r\n0\r\n' + (b"X-Pad: " + b"v" * 600 + b"\r\n") * 8 + b"\r\n"
        )
        st_amp_tr, body_amp_tr = _raw_http_request(
            host, port, _chunked_req(host, port, amp_trailers)
        )
        assert st_amp_tr == 400
        assert body_amp_tr["error"]["code"] == "INVALID_PAYLOAD"

        # 4. Vetor TCP chunk_ext_nul + CTLs e sintaxe RFC 9112 malformada -> 400 INVALID_PAYLOAD
        bad_ext_cases = (
            b'c;ext=1\x00\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c;ext="val\x00ue"\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c;ext=1\x01\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c;ext=1\x7f\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c;\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c;ext=\r\n{"seed": 17}\r\n0\r\n\r\n',
            b'c;bad name=1\r\n{"seed": 17}\r\n0\r\n\r\n',
            b"0;ext=bad\x00\r\n\r\n",
        )
        for bad_ext_body in bad_ext_cases:
            st_ext, body_ext = _raw_http_request(host, port, _chunked_req(host, port, bad_ext_body))
            assert st_ext == 400, f"chunk-ext inválido deve retornar 400: {bad_ext_body!r}"
            assert body_ext["error"]["code"] == "INVALID_PAYLOAD"

        # 5. Vetor TCP trailer_nul_in_name + caracteres fora de tchar -> 400 INVALID_PAYLOAD
        bad_trailer_name_cases = (
            b'c\r\n{"seed": 17}\r\n0\r\nX-Check\x00sum: ok\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Check\x7f: ok\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Check : ok\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Check(1): ok\r\n\r\n',
        )
        for bad_name_body in bad_trailer_name_cases:
            st_tn, body_tn = _raw_http_request(host, port, _chunked_req(host, port, bad_name_body))
            assert st_tn == 400, f"Nome de trailer inválido deve retornar 400: {bad_name_body!r}"
            assert body_tn["error"]["code"] == "INVALID_PAYLOAD"

        # 6. Vetor TCP trailer_nul_in_val + demais bytes CTL (0x00-0x08, 0x0A-0x1F, 0x7F) -> 400
        bad_trailer_val_cases = (
            b'c\r\n{"seed": 17}\r\n0\r\nX-Checksum: ok\x00bad\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Checksum: ok\x08bad\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Checksum: ok\x1fbad\r\n\r\n',
            b'c\r\n{"seed": 17}\r\n0\r\nX-Checksum: ok\x7fbad\r\n\r\n',
        )
        for bad_val_body in bad_trailer_val_cases:
            st_tv, body_tv = _raw_http_request(host, port, _chunked_req(host, port, bad_val_body))
            assert st_tv == 400, f"Valor de trailer com CTL deve retornar 400: {bad_val_body!r}"
            assert body_tv["error"]["code"] == "INVALID_PAYLOAD"

    # 7. Limite de chunks (_MAX_CHUNK_COUNT) com payload e fio dentro do orçamento -> 400 INVALID_PAYLOAD
    with _running_http_server(service, max_body_bytes=4096) as server_many:
        host_m, port_m = server_many.server_address[:2]
        too_many_chunks = b"1\r\na\r\n" * (_MAX_CHUNK_COUNT + 1) + b"0\r\n\r\n"
        st_many, body_many = _raw_http_request(
            host_m, port_m, _chunked_req(host_m, port_m, too_many_chunks)
        )
        assert st_many == 400
        assert body_many["error"]["code"] == "INVALID_PAYLOAD"
        assert body_many["error"]["details"]["max_chunk_count"] == _MAX_CHUNK_COUNT

    # 8. Validação direta de max_wire_bytes explícito em _read_chunked_body
    raw_ok, err_wire = _read_chunked_body(
        io.BytesIO(b'c\r\n{"seed": 17}\r\n0\r\n\r\n'),
        max_body_bytes=64,
        max_wire_bytes=20,
    )
    assert raw_ok is None
    assert err_wire is not None
    assert err_wire.status_code == 400
    assert err_wire.body["error"]["code"] == "INVALID_PAYLOAD"
    assert err_wire.body["error"]["details"]["max_wire_bytes"] == 20

    raw_within, err_within = _read_chunked_body(
        io.BytesIO(b'c\r\n{"seed": 17}\r\n0\r\n\r\n'),
        max_body_bytes=64,
        max_wire_bytes=22,
    )
    assert err_within is None
    assert raw_within == b'{"seed": 17}'

    for invalid_wire in (0, -1, True):
        with pytest.raises(ValueError, match="max_wire_bytes"):
            _read_chunked_body(
                io.BytesIO(b"0\r\n\r\n"),
                max_body_bytes=64,
                max_wire_bytes=invalid_wire,  # type: ignore[arg-type]
            )


def test_service_cli_sha256_validator_rejects_trailing_newline() -> None:
    """Rejeita fail-closed digests SHA-256 com '\\n' ou whitespace externo em `_is_valid_sha256_digest`."""
    assert _is_valid_sha256_digest("a" * 64) is True
    assert _is_valid_sha256_digest("sha256:" + "a" * 64) is True
    assert _is_valid_sha256_digest("blake3:" + "A" * 64) is True
    assert _is_valid_sha256_digest("0x" + "1" * 64) is True

    malformed_digests = (
        "sha256:" + "a" * 64 + "\n",
        "a" * 64 + "\n",
        "\n" + "a" * 64,
        " " + "a" * 64,
        "a" * 64 + " ",
        "sha256: " + "a" * 64,
        "blake3:" + "a" * 64 + "\r\n",
        "0x" + "a" * 64 + "\n",
        "a" * 63 + "\n",
    )
    for bad_digest in malformed_digests:
        assert _is_valid_sha256_digest(bad_digest) is False, (
            f"Digest malformado aceito indevidamente: {bad_digest!r}"
        )


def _has_unescaped_dollar_anchor(pattern: str) -> bool:
    """Retorna True se o padrão regex contém âncora `$` não escapada fora de classe `[...]`."""
    in_char_class = False
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[" and not in_char_class:
            in_char_class = True
        elif ch == "]" and in_char_class:
            in_char_class = False
        elif ch == "$" and not in_char_class:
            return True
        i += 1
    return False


def _flags_include_multiline(flags_node: ast.AST | None) -> bool:
    """Retorna True se a expressão de flags da chamada `re.compile` inclui `re.MULTILINE`/`re.M`."""
    if flags_node is None:
        return False
    for subnode in ast.walk(flags_node):
        if (
            isinstance(subnode, ast.Attribute)
            and isinstance(subnode.value, ast.Name)
            and subnode.value.id == "re"
            and subnode.attr in {"MULTILINE", "M"}
        ):
            return True
        if isinstance(subnode, ast.Name) and subnode.id in {"MULTILINE", "M"}:
            return True
    return False


def test_reality_compiler_ast_forbids_dollar_anchor_regexes() -> None:
    """Invariante AST: nenhum módulo de produção em `python/reality_compiler/` usa `$` em `re.compile` ou `.match()` em validadores."""
    pkg_root = Path(__file__).resolve().parents[1]
    prod_modules = sorted(pkg_root.glob("*.py"))
    expected_modules = {"rir_v0_c14n2.py", "compiler_engine.py", "service_cli.py"}
    found_names = {p.name for p in prod_modules}
    assert expected_modules.issubset(found_names), (
        f"Módulos esperados ausentes em {pkg_root}: {expected_modules - found_names}"
    )

    violations: list[str] = []
    for module_path in prod_modules:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        compiled_regex_vars: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                if (
                    isinstance(node.value.func, ast.Attribute)
                    and isinstance(node.value.func.value, ast.Name)
                    and node.value.func.value.id == "re"
                    and node.value.func.attr == "compile"
                ):
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            compiled_regex_vars.add(target.id)
            elif isinstance(node, ast.AnnAssign) and isinstance(node.value, ast.Call):
                if (
                    isinstance(node.value.func, ast.Attribute)
                    and isinstance(node.value.func.value, ast.Name)
                    and node.value.func.value.id == "re"
                    and node.value.func.attr == "compile"
                ) and isinstance(node.target, ast.Name):
                    compiled_regex_vars.add(node.target.id)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            if (
                isinstance(node.func, ast.Attribute)
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "re"
                and node.func.attr == "compile"
            ):
                pattern_node: ast.AST | None = node.args[0] if node.args else None
                flags_node: ast.AST | None = node.args[1] if len(node.args) >= 2 else None
                for kw in node.keywords:
                    if kw.arg == "pattern":
                        pattern_node = kw.value
                    elif kw.arg == "flags":
                        flags_node = kw.value

                if isinstance(pattern_node, ast.Constant):
                    if isinstance(pattern_node.value, str):
                        pattern_str = pattern_node.value
                    elif isinstance(pattern_node.value, bytes):
                        pattern_str = pattern_node.value.decode("latin-1")
                    else:
                        pattern_str = ""
                    if _has_unescaped_dollar_anchor(pattern_str) and not _flags_include_multiline(
                        flags_node
                    ):
                        violations.append(
                            f"{module_path.name}:{node.lineno}: re.compile({pattern_str!r}) usa '$' sem "
                            "re.MULTILINE (use '\\A...\\Z' com flags=re.ASCII e .fullmatch())."
                        )
            elif (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "match"
                and isinstance(node.func.value, ast.Name)
                and (node.func.value.id == "re" or node.func.value.id in compiled_regex_vars)
            ):
                violations.append(
                    f"{module_path.name}:{node.lineno}: {node.func.value.id}.match(...) proibido "
                    "em validadores (use .fullmatch() com âncoras '\\A...\\Z')."
                )

    assert violations == [], (
        "Violações de âncora '$' ou '.match()' detectadas em python/reality_compiler/:\n"
        + "\n".join(violations)
    )


def test_reality_compiler_ast_requires_allow_nan_false_on_json_dumps() -> None:
    """Invariante AST: todo módulo de produção em `python/reality_compiler/` exige `allow_nan=False` em `json.dumps`."""
    pkg_root = Path(__file__).resolve().parents[1]
    prod_modules = sorted(pkg_root.glob("*.py"))
    expected_modules = {
        "compiler_engine.py",
        "diff_physics_backend.py",
        "ir_contracts.py",
        "service_cli.py",
    }
    found_names = {p.name for p in prod_modules}
    assert expected_modules.issubset(found_names), (
        f"Módulos esperados ausentes em {pkg_root}: {expected_modules - found_names}"
    )

    violations: list[str] = []
    for module_path in prod_modules:
        tree = ast.parse(module_path.read_text(encoding="utf-8"), filename=str(module_path))
        json_module_aliases: set[str] = {"json"}
        json_dumps_aliases: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "json":
                        json_module_aliases.add(alias.asname or alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module == "json":
                for alias in node.names:
                    if alias.name == "dumps":
                        json_dumps_aliases.add(alias.asname or alias.name)

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            is_json_dumps = (
                isinstance(node.func, ast.Attribute)
                and node.func.attr == "dumps"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id in json_module_aliases
            ) or (isinstance(node.func, ast.Name) and node.func.id in json_dumps_aliases)
            if not is_json_dumps:
                continue

            has_allow_nan_false = any(
                kw.arg == "allow_nan"
                and isinstance(kw.value, ast.Constant)
                and kw.value.value is False
                for kw in node.keywords
            )
            if not has_allow_nan_false:
                violations.append(
                    f"{module_path.name}:{node.lineno}: chamada json.dumps(...) sem allow_nan=False explícito."
                )

    assert violations == [], (
        "Chamadas json.dumps sem allow_nan=False detectadas em python/reality_compiler/:\n"
        + "\n".join(violations)
    )


def test_wave1_backend_evaluate_theory_blocks_empirical_promotion_bypass_vectors() -> None:
    """Rejeita fail-closed vetores de bypass em Wave1DynamicBackend.evaluate_theory (modo Wave 1 e fallback)."""
    valid_commitment = "a" * 64
    valid_token = "b" * 64

    def _base_payload() -> dict[str, Any]:
        return {
            "hypothesis_id": "hyp-eval-bypass-guard",
            "software_formal_proof": "LEAN_OR_WASM_PROVED",
            "requested_status": "VERIFIED_IN_SCOPE",
            "verification_rmse_threshold": 0.5,
            "falsification_rmse_threshold": 1.0,
            "holdout_evidence": {
                "sample_count": 12,
                "rmse": 0.1,
                "max_abs_error": 0.2,
                "holdout_commitment_sha256": valid_commitment,
                "audit_token_hash": valid_token,
            },
        }

    wave1_backend = Wave1DynamicBackend()
    fallback_backend = Wave1DynamicBackend()
    fallback_backend._eval_mod = None
    fallback_backend._revision_engine = None

    for backend in (wave1_backend, fallback_backend):
        # 1. rmse negativo, booleano ou não finito deve ser bloqueado
        for bad_rmse in (-0.01, -1.0, False, True, math.nan, math.inf, -math.inf):
            payload = _base_payload()
            payload["holdout_evidence"]["rmse"] = bad_rmse
            with pytest.raises(EpistemicRejectionError) as exc_info:
                backend.evaluate_theory(payload)
            assert exc_info.value.error_code == "EMPIRICAL_CONFLATION_BLOCKED"

        # 2. max_abs_error como NaN, Inf, negativo, booleano ou não numérico deve ser bloqueado
        for bad_max_err in (math.nan, math.inf, -math.inf, -0.5, True, False, "invalid", None):
            payload = _base_payload()
            payload["holdout_evidence"]["max_abs_error"] = bad_max_err
            with pytest.raises(EpistemicRejectionError) as exc_info:
                backend.evaluate_theory(payload)
            assert exc_info.value.error_code == "EMPIRICAL_CONFLATION_BLOCKED"

        # 3. Limiares Inf, NaN, bool ou string devem ser rejeitados com InvalidPayloadError
        for ver_thr, fals_thr in (
            (math.inf, math.inf),
            (0.5, math.inf),
            (math.nan, 1.0),
            (0.5, math.nan),
            (True, 1.0),
            (0.5, True),
            (False, 1.0),
            ("inf", "inf"),
        ):
            payload = _base_payload()
            payload["verification_rmse_threshold"] = ver_thr
            payload["falsification_rmse_threshold"] = fals_thr
            with pytest.raises(InvalidPayloadError):
                backend.evaluate_theory(payload)

        # 4. Hashes não-hex, nulos, maiúsculos, prefixados ou com whitespace devem ser bloqueados
        for bad_hash in (
            "not-a-hex-hash",
            "z" * 64,
            "0" * 64,
            "A" * 64,
            "0x" + "a" * 64,
            " " + "a" * 64,
            "a" * 64 + "\n",
        ):
            for hash_field in ("holdout_commitment_sha256", "audit_token_hash"):
                payload = _base_payload()
                payload["holdout_evidence"][hash_field] = bad_hash
                with pytest.raises(EpistemicRejectionError) as exc_info:
                    backend.evaluate_theory(payload)
                assert exc_info.value.error_code == "EMPIRICAL_CONFLATION_BLOCKED"


def test_wave1_evaluate_theory_and_evidence_bundle_reject_invalid_metrics_and_whitespace_digests() -> (
    None
):
    """Consumidor (RC-M11/RC-M12/F0.1): evaluate_theory e EvidenceBundleInput rejeitam métricas/limiares/digests inválidos."""
    from reality_compiler.service_cli import EpistemicRejectionError

    backend = Wave1DynamicBackend()
    valid_holdout = hashlib.sha256(b"wave1-holdout-valid").hexdigest()
    valid_token = hashlib.sha256(b"wave1-token-valid").hexdigest()

    def _base_payload() -> dict[str, Any]:
        return {
            "hypothesis_id": "hyp-wave1-strict-v1",
            "verification_rmse_threshold": 0.5,
            "falsification_rmse_threshold": 1.0,
            "holdout_evidence": {
                "sample_count": 12,
                "rmse": 0.12,
                "max_abs_error": 0.25,
                "holdout_commitment_sha256": valid_holdout,
                "audit_token_hash": valid_token,
            },
        }

    # 1. Limiares inválidos (bool, NaN, Inf, negativo) -> InvalidPayloadError
    for bad_verif, bad_falsif in (
        (True, 1.0),
        (0.5, True),
        (float("nan"), 1.0),
        (0.5, float("nan")),
        (0.5, float("inf")),
        (float("inf"), float("inf")),
        (-0.1, 1.0),
    ):
        payload = _base_payload()
        payload["verification_rmse_threshold"] = bad_verif
        payload["falsification_rmse_threshold"] = bad_falsif
        with pytest.raises(InvalidPayloadError):
            backend.evaluate_theory(payload)

    # 2. Métricas inválidas (rmse < 0, max_abs_error bool/NaN/Inf/<0) -> EpistemicRejectionError
    for bad_key, bad_val in (
        ("rmse", -0.05),
        ("max_abs_error", True),
        ("max_abs_error", False),
        ("max_abs_error", float("nan")),
        ("max_abs_error", float("inf")),
        ("max_abs_error", -1.0),
        ("max_abs_error", "0.25"),
    ):
        payload = _base_payload()
        payload["holdout_evidence"][bad_key] = bad_val
        with pytest.raises(EpistemicRejectionError):
            backend.evaluate_theory(payload)

    # 3. Hashes inválidos (não-hex, zeroed, com espaços/\n nas bordas) -> EpistemicRejectionError
    for bad_hash in (
        "non-hex-digest",
        "0" * 64,
        f" {valid_holdout}",
        f"{valid_holdout}\n",
        f"  {valid_holdout}  ",
    ):
        for hash_field in ("holdout_commitment_sha256", "audit_token_hash"):
            payload = _base_payload()
            payload["holdout_evidence"][hash_field] = bad_hash
            with pytest.raises(EpistemicRejectionError):
                backend.evaluate_theory(payload)

    # 4. EvidenceBundleInput.from_mapping preserva valor bruto (sem .strip() silencioso)
    #    para que o verificador F0.1 rejeite digests SHA-256 com espaços/\n nas bordas.
    valid_digest = hashlib.sha256(b"bundle-strict-digest").hexdigest()
    padded_digest = f" {valid_digest}\n"

    bundle_padded = EvidenceBundleInput.from_mapping(
        {
            "test_executions": [
                {
                    "test_id": "RC-T001",
                    "invariant_id": "RC-I01",
                    "positive_evidence": ["ok"],
                    "negative_evidence": ["blocked"],
                    "evidence_digest_sha256": padded_digest,
                    "passed": True,
                }
            ],
            "rc_lab_001": {
                "lab_id": "RC-LAB-001",
                "seed": 42,
                "linear_status": "FALSIFIED",
                "quadratic_status": "VERIFIED_IN_SCOPE",
                "report_sha256": padded_digest,
                "holdout_commitment_sha256": padded_digest,
            },
            "external_independent_review": {
                "status": "VERIFIED_IN_SCOPE",
                "reviewer_id": "external-auditor-1",
                "generator_id": "arkhe-generator-1",
                "artifact_digest": padded_digest,
                "signature": "sig-valid-1",
                "summary": "ok",
            },
            "bundle_digest_sha256": padded_digest,
        }
    )
    assert bundle_padded.test_executions[0].evidence_digest_sha256 == padded_digest
    assert bundle_padded.rc_lab_001 is not None
    assert bundle_padded.rc_lab_001.report_sha256 == padded_digest
    assert bundle_padded.rc_lab_001.holdout_commitment_sha256 == padded_digest
    assert bundle_padded.external_independent_review is not None
    assert bundle_padded.external_independent_review.artifact_digest == padded_digest
    assert bundle_padded.bundle_digest_sha256 == padded_digest

    # Verificador F0.1 rejeita todos os digests com whitespace nas bordas
    assert _is_valid_sha256_digest(bundle_padded.test_executions[0].evidence_digest_sha256) is False
    assert _is_valid_sha256_digest(bundle_padded.rc_lab_001.report_sha256) is False
    assert _is_valid_sha256_digest(bundle_padded.rc_lab_001.holdout_commitment_sha256) is False
    assert (
        _is_valid_sha256_digest(bundle_padded.external_independent_review.artifact_digest) is False
    )
    assert _is_valid_sha256_digest(bundle_padded.bundle_digest_sha256) is False

    readiness = evaluate_readiness(evidence=bundle_padded)
    assert readiness.verdict == ReadinessVerdict.FREEZE_NOT_AUTHORIZED
