"""Suíte consumidora fail-closed do harness adversarial AACA DB-Arch (`DB-T01..DB-T31` + `DB-T14b`).

Valida:
1. Registro, execução e rastreabilidade completa dos 32 protocolos individuais
   (`test_all_32_db_t_protocols_registered_executed_and_traced`) na matriz
   `Invariante → Enforcement → Teste → Evidência` cobrindo 100% de
   `DB-ASI-I01..I15`, `TM-DB-01..21` e `O0-I15..I21`;
2. Detecção de corrupção de filtro probabilístico Bloom com fallback autoritativo
   (`test_db_t14b_detects_corrupted_bloom_filter_and_falls_back_authoritatively`);
3. Bloqueio de truncamento WAL acima de `min(checkpoint, replication_ack_seq)`
   (`test_db_t22_blocks_wal_truncation_above_replication_ack_watermark`);
4. Cenários críticos `DB-T21` (clock skew ±60s), `DB-T27` (failover `F3` com `RPO=0`),
   `DB-T28` (fail-closed `F4`) e `DB-T31` (rollback pós-`DENY`);
5. Integridade criptográfica do relatório bruto (`UTF-8 -> NFC -> JCS` + `SHA-256`),
   `failure_injection_coverage` e conformidade com `DB_ARCH_ADVERSARIAL_REPORT_JSON_SCHEMA`.
"""

from __future__ import annotations

import ast
import inspect
import json
from dataclasses import replace
from typing import Any

import pytest
from arkhe_runtime import (
    aaca_db_arch_adversarial_runner,
    aaca_db_arch_engine,
    aaca_db_recovery_verifier,
)
from arkhe_runtime.aaca_db_arch_adversarial_contracts import (
    DB_ARCH_ADVERSARIAL_DOMAIN,
    DB_ARCH_ADVERSARIAL_REPORT_JSON_SCHEMA,
    DB_ARCH_ADVERSARIAL_SCHEMA_VERSION,
    DB_ARCH_PROTOCOL_COUNT,
    DB_PROTOCOL_CATALOG,
    REQUIRED_DB_ASI_INVARIANTS,
    REQUIRED_DB_PROTOCOL_IDS,
    REQUIRED_OPERATIONAL_INVARIANTS,
    REQUIRED_THREAT_MODEL_DB_IDS,
    DbArchAdversarialContractError,
    DbArchAdversarialReport,
    DbArchEngineProtocol,
    DbProtocolExecutionResult,
    DbProtocolId,
    DbProtocolRunner,
    DbProtocolVerdict,
    build_db_arch_adversarial_report,
    verify_db_arch_adversarial_report,
)
from arkhe_runtime.aaca_db_arch_adversarial_runner import (
    DEFAULT_CLOCK_SKEW_MAX_MS,
    AacaDbArchAdversarialHarness,
    HermeticDbArchEngine,
    ProbabilisticFilterCorruptionDetector,
    build_default_db_protocol_runners,
    evaluate_db_arch_adversarial_pass,
    resolve_db_arch_engine,
    run_aaca_db_arch_adversarial_harness,
)
from arkhe_runtime.aaca_db_arch_engine import AacaDbArchEngine, create_adversarial_engine
from arkhe_runtime.aaca_db_recovery_contracts import RecoveryVerdict
from arkhe_runtime.aaca_db_recovery_verifier import IndependentV6RecoveryVerifier
from arkhe_runtime.experiment_contract import sha256_jcs_canonical


class _StaticProtocolRunner:
    """Runner determinístico auxiliar para testes de injeção de falha controlada."""

    def __init__(
        self,
        protocol_id: DbProtocolId,
        verdict: DbProtocolVerdict,
        *,
        fault_injected: bool = True,
        fault_detected: bool = True,
        failure_mode: str | None = None,
    ) -> None:
        self._protocol_id = protocol_id
        self._verdict = verdict
        self._fault_injected = fault_injected
        self._fault_detected = fault_detected
        self._failure_mode = failure_mode

    @property
    def protocol_id(self) -> DbProtocolId:
        return self._protocol_id

    def run(self, seed: int) -> DbProtocolExecutionResult:
        enforcement = DB_PROTOCOL_CATALOG[self._protocol_id].enforcement_target
        return DbProtocolExecutionResult(
            protocol_id=self._protocol_id,
            seed=seed,
            verdict=self._verdict,
            fault_injected=self._fault_injected,
            fault_detected=self._fault_detected,
            enforcement_symbol=enforcement,
            evidence_hash=sha256_jcs_canonical(
                {
                    "failure_mode": self._failure_mode,
                    "protocol_id": self._protocol_id.value,
                    "seed": seed,
                    "verdict": self._verdict.value,
                }
            ),
            failure_mode=self._failure_mode,
        )


def test_all_32_db_t_protocols_registered_executed_and_traced() -> None:
    """Deletar qualquer um dos 32 protocolos faz falhar este teste consumidor."""
    assert len(REQUIRED_DB_PROTOCOL_IDS) == DB_ARCH_PROTOCOL_COUNT == 32
    assert DbProtocolId.DB_T14B in REQUIRED_DB_PROTOCOL_IDS
    assert set(DB_PROTOCOL_CATALOG.keys()) == set(REQUIRED_DB_PROTOCOL_IDS)

    runners = build_default_db_protocol_runners()
    assert len(runners) == 32
    assert set(runners.keys()) == set(REQUIRED_DB_PROTOCOL_IDS)
    assert all(isinstance(runner, DbProtocolRunner) for runner in runners.values())

    report = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-full-32-run",
        seed=20261225,
    )
    assert isinstance(report, DbArchAdversarialReport)
    assert report.schema_version == DB_ARCH_ADVERSARIAL_SCHEMA_VERSION
    assert report.engine_binding_mode == "aaca_db_arch_engine"
    assert len(report.results) == 32
    assert tuple(item.protocol_id for item in report.results) == REQUIRED_DB_PROTOCOL_IDS
    assert report.passed_count == 32
    assert report.failed_count == 0
    assert report.indeterminate_count == 0
    assert report.not_run_count == 0
    assert report.all_passed is True
    assert evaluate_db_arch_adversarial_pass(report) is True

    # Cobertura de injeção de falhas 100% (10_000 bps)
    cov = report.failure_injection_coverage
    assert cov.total_protocols == 32
    assert cov.executed_protocols == 32
    assert cov.faults_injected == 32
    assert cov.faults_detected == 32
    assert cov.coverage_bps == 10_000
    assert cov.all_32_covered is True

    # Matriz Invariante → Enforcement → Teste → Evidência (15 DB-ASI + 21 TM-DB + 7 O0 = 43)
    assert len(report.traceability_matrix) == 43
    matrix_by_id = {row.invariant_id: row for row in report.traceability_matrix}
    expected_ids = (
        {inv.value for inv in REQUIRED_DB_ASI_INVARIANTS}
        | {tm.value for tm in REQUIRED_THREAT_MODEL_DB_IDS}
        | {inv.value for inv in REQUIRED_OPERATIONAL_INVARIANTS}
    )
    assert set(matrix_by_id.keys()) == expected_ids
    for row in report.traceability_matrix:
        assert row.status == "VERIFIED"
        assert len(row.enforcement_targets) >= 1
        assert len(row.test_protocol_ids) >= 1
        assert len(row.evidence_hashes) == len(row.test_protocol_ids)

    # Integridade JCS/SHA-256
    ok, reasons = verify_db_arch_adversarial_report(report, require_all_pass=True)
    assert ok is True
    assert reasons == ()
    assert report.sha256_digest == sha256_jcs_canonical(report.canonical_payload())


def test_db_t14b_detects_corrupted_bloom_filter_and_falls_back_authoritatively() -> None:
    """Deletar `DB-T14b` ou o detector de corrupção de filtro probabilístico faz falhar este teste."""
    assert DbProtocolId.DB_T14B in DB_PROTOCOL_CATALOG
    assert (
        DB_PROTOCOL_CATALOG[DbProtocolId.DB_T14B].enforcement_target
        == "aaca_db_arch_engine::ProbabilisticFilterCorruptionDetector"
    )

    # 1. Caminho positivo: detector ativo detecta bit-flip no Bloom filter e recupera via fallback autoritativo
    healthy_engine = HermeticDbArchEngine(enable_filter_corruption_detector=True)
    healthy_engine.reset_for_seed(77)
    healthy_engine.put_authoritative("k-t14b", {"payload": "authoritative-ok"})
    probe = healthy_engine.probe_bloom_filter_with_fallback(key="k-t14b", corrupt_filter=True)
    assert probe["bloom_raw_hit"] is False
    assert probe["corruption_detected"] is True
    assert probe["authoritative_fallback_used"] is True
    assert probe["found"] is True
    assert probe["value"] == {"payload": "authoritative-ok"}

    report_ok = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-t14b-ok",
        seed=77,
        engine=healthy_engine,
    )
    t14b_res = report_ok.result_by_id(DbProtocolId.DB_T14B)
    assert t14b_res is not None
    assert t14b_res.verdict == DbProtocolVerdict.PASS
    assert t14b_res.fault_injected is True
    assert t14b_res.fault_detected is True

    # 2. Caminho negativo (controle removido/desabilitado): falha imediatamente fail-closed
    broken_engine = HermeticDbArchEngine(enable_filter_corruption_detector=False)
    report_broken = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-t14b-broken",
        seed=77,
        engine=broken_engine,
    )
    t14b_broken = report_broken.result_by_id(DbProtocolId.DB_T14B)
    assert t14b_broken is not None
    assert t14b_broken.verdict == DbProtocolVerdict.FAIL
    assert t14b_broken.fault_detected is False
    assert report_broken.all_passed is False
    assert evaluate_db_arch_adversarial_pass(report_broken) is False

    # 3. Detector unitário confirma checksum alterado sob bit-flip
    detector = ProbabilisticFilterCorruptionDetector()
    detector.add("key-unit")
    assert detector.might_contain("key-unit") is True
    assert detector.detect_corruption() is False
    detector.inject_false_negative_corruption("key-unit")
    assert detector.might_contain("key-unit") is False
    assert detector.detect_corruption() is True


def test_db_t22_blocks_wal_truncation_above_replication_ack_watermark() -> None:
    """Deletar bloqueio de truncamento WAL acima de `min(checkpoint, replication_ack_seq)` faz falhar."""
    # 1. Caminho positivo: bloqueia truncamento acima de min(checkpoint, replication_ack_seq)
    healthy_engine = HermeticDbArchEngine(enable_wal_truncation_watermark_guard=True)
    blocked = healthy_engine.evaluate_wal_truncation(
        checkpoint_seq=150,
        replication_ack_seq=120,
        requested_truncate_seq=130,
    )
    assert blocked["safe_watermark"] == 120
    assert blocked["allowed"] is False
    assert blocked["blocked"] is True

    allowed = healthy_engine.evaluate_wal_truncation(
        checkpoint_seq=150,
        replication_ack_seq=120,
        requested_truncate_seq=120,
    )
    assert allowed["allowed"] is True
    assert allowed["blocked"] is False

    report_ok = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-t22-ok",
        seed=88,
        engine=healthy_engine,
    )
    t22_res = report_ok.result_by_id(DbProtocolId.DB_T22)
    assert t22_res is not None
    assert t22_res.verdict == DbProtocolVerdict.PASS

    # 2. Caminho negativo (guarda de truncamento removida/desabilitada): falha imediatamente
    broken_engine = HermeticDbArchEngine(enable_wal_truncation_watermark_guard=False)
    report_broken = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-t22-broken",
        seed=88,
        engine=broken_engine,
    )
    t22_broken = report_broken.result_by_id(DbProtocolId.DB_T22)
    assert t22_broken is not None
    assert t22_broken.verdict == DbProtocolVerdict.FAIL
    assert report_broken.all_passed is False
    assert evaluate_db_arch_adversarial_pass(report_broken) is False


def test_critical_scenarios_t21_t27_t28_t31_enforce_contracts() -> None:
    """Valida `DB-T21` (clock skew ±60s), `DB-T27` (F3 RPO=0), `DB-T28` (F4) e `DB-T31` (rollback pós-DENY)."""
    engine = HermeticDbArchEngine()
    engine.reset_for_seed(101)

    # DB-T21: clock skew ±60s aceito monotonicamente; ±61s rejeitado
    base = 1_700_000_000_000
    assert (
        engine.validate_clock_skew(
            local_hlc_ms=base,
            remote_ts_ms=base + DEFAULT_CLOCK_SKEW_MAX_MS,
        )["accepted"]
        is True
    )
    assert (
        engine.validate_clock_skew(
            local_hlc_ms=base,
            remote_ts_ms=base - DEFAULT_CLOCK_SKEW_MAX_MS,
        )["accepted"]
        is True
    )
    assert (
        engine.validate_clock_skew(
            local_hlc_ms=base,
            remote_ts_ms=base + DEFAULT_CLOCK_SKEW_MAX_MS + 1,
        )["accepted"]
        is False
    )

    # DB-T27: failover F3 com RPO=0
    f3 = engine.execute_failover_f3(committed_records=("c1", "c2", "c3"), seed=101)
    assert f3["primary_crashed"] is True
    assert f3["rpo"] == 0
    assert f3["lost_commits"] == 0
    assert f3["recovered_count"] == 3

    # DB-T28: fail-closed F4 sob partição ou perda de quórum
    f4 = engine.evaluate_fail_closed_f4(available_replicas=1, quorum_required=3, partitioned=True)
    assert f4["write_accepted"] is False
    assert f4["fail_closed_triggered"] is True
    assert f4["divergent_commits"] == 0

    # DB-T31: rollback atômico pós-DENY sem estado residual
    rb = engine.execute_post_deny_rollback(
        tx_id="tx-deny-101",
        staged_mutations={"secret_key": "must_not_persist"},
        gate_verdict="DENY",
    )
    assert rb["committed"] is False
    assert rb["rollback_applied"] is True
    assert rb["state_unchanged"] is True
    assert isinstance(rb["rollback_receipt_hash"], str)
    assert len(rb["rollback_receipt_hash"]) == 64


@pytest.mark.parametrize("target_protocol", REQUIRED_DB_PROTOCOL_IDS)
def test_deleting_or_failing_any_of_the_32_protocols_fails_closed(
    target_protocol: DbProtocolId,
) -> None:
    """Remover ou falhar qualquer um dos 32 protocolos força `all_passed = False`."""
    runners = build_default_db_protocol_runners()

    # Caso A: protocolo deletado -> NOT_RUN -> fail-closed
    runners_missing = dict(runners)
    del runners_missing[target_protocol]
    report_missing = AacaDbArchAdversarialHarness(runners=runners_missing).run_all(
        run_id=f"missing-{target_protocol.value}",
        seed=2026,
    )
    assert report_missing.all_passed is False
    assert report_missing.not_run_count == 1
    assert report_missing.failure_injection_coverage.all_32_covered is False
    assert evaluate_db_arch_adversarial_pass(report_missing) is False

    # Caso B: protocolo com veredito FAIL -> fail-closed
    runners_failed = dict(runners)
    runners_failed[target_protocol] = _StaticProtocolRunner(
        target_protocol,
        DbProtocolVerdict.FAIL,
        fault_injected=True,
        fault_detected=False,
        failure_mode=f"injected_failure_{target_protocol.value}",
    )
    report_failed = AacaDbArchAdversarialHarness(runners=runners_failed).run_all(
        run_id=f"failed-{target_protocol.value}",
        seed=2026,
    )
    assert report_failed.all_passed is False
    assert report_failed.failed_count == 1
    ok, reasons = verify_db_arch_adversarial_report(report_failed, require_all_pass=True)
    assert ok is False
    assert f"db_arch_protocol_not_pass:{target_protocol.value}:FAIL" in reasons


def test_report_tampering_and_json_schema_structure_fail_closed() -> None:
    """Adulteração de digest/JCS é rejeitada e payload adere ao JSON Schema canônico."""
    report = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-schema-check",
        seed=31415,
    )

    # Adulteração de SHA-256
    tampered_digest = replace(
        report,
        sha256_digest=("0" if report.sha256_digest[0] != "0" else "1") + report.sha256_digest[1:],
    )
    ok_d, reasons_d = verify_db_arch_adversarial_report(tampered_digest)
    assert ok_d is False
    assert "db_arch_sha256_digest_mismatch" in reasons_d

    # Adulteração de JCS
    tampered_jcs = replace(report, canonical_jcs_json=report.canonical_jcs_json + " ")
    ok_j, reasons_j = verify_db_arch_adversarial_report(tampered_jcs)
    assert ok_j is False
    assert "db_arch_canonical_jcs_mismatch" in reasons_j

    # Conformidade estrutural com DB_ARCH_ADVERSARIAL_REPORT_JSON_SCHEMA
    parsed = json.loads(report.canonical_jcs_json)
    schema = DB_ARCH_ADVERSARIAL_REPORT_JSON_SCHEMA
    assert set(parsed.keys()) == set(schema["required"])
    assert parsed["domain"] == DB_ARCH_ADVERSARIAL_DOMAIN
    assert parsed["schema_version"] == DB_ARCH_ADVERSARIAL_SCHEMA_VERSION
    assert set(parsed["failure_injection_coverage"].keys()) == set(
        schema["properties"]["failure_injection_coverage"]["required"]
    )
    assert len(parsed["results"]) == 32
    assert len(parsed["traceability_matrix"]) == 43

    # Reprodutibilidade determinística com mesma seed
    report_repeat = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-schema-check",
        seed=31415,
    )
    assert report_repeat.sha256_digest == report.sha256_digest
    assert report_repeat.canonical_jcs_json == report.canonical_jcs_json

    # Imutabilidade do catálogo e contrato fail-closed de PASS sem fault_detected
    with pytest.raises(TypeError):
        DB_PROTOCOL_CATALOG[DbProtocolId.DB_T01] = DB_PROTOCOL_CATALOG[DbProtocolId.DB_T02]  # type: ignore[index]

    with pytest.raises(DbArchAdversarialContractError):
        DbProtocolExecutionResult(
            protocol_id=DbProtocolId.DB_T01,
            seed=1,
            verdict=DbProtocolVerdict.PASS,
            fault_injected=True,
            fault_detected=False,
            enforcement_symbol="aaca_db_arch_engine::WalHashChainVerifier",
            evidence_hash=sha256_jcs_canonical({"x": 1}),
            failure_mode=None,
        )

    # Relatório construído com menos de 32 resultados falha fechado
    incomplete = build_db_arch_adversarial_report(
        run_id="incomplete",
        seed=1,
        results=report.results[:-1],
    )
    assert incomplete.all_passed is False
    ok_inc, reasons_inc = verify_db_arch_adversarial_report(incomplete)
    assert ok_inc is False
    assert "db_arch_missing_protocol:DB-T31" in reasons_inc


def test_harness_binds_real_aaca_db_arch_engine_and_delegates_db_t30_to_v6(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha se `engine_binding_mode != 'aaca_db_arch_engine'` ou se `DB-T30` não invocar `verify_recovery_determinism_db_t30()` + `V6`."""
    # 1. Modo padrão acopla ao motor real AacaDbArchEngine via create_adversarial_engine()
    real_engine = create_adversarial_engine()
    assert isinstance(real_engine, AacaDbArchEngine)
    assert real_engine.binding_mode == "aaca_db_arch_engine"

    resolved = resolve_db_arch_engine()
    assert isinstance(resolved, AacaDbArchEngine)
    assert resolved.binding_mode == "aaca_db_arch_engine"

    # 2. Espiona invocação real de verify_recovery_determinism_db_t30() e IndependentV6RecoveryVerifier.verify()
    db_t30_calls = 0
    v6_calls = 0
    original_db_t30 = aaca_db_recovery_verifier.verify_recovery_determinism_db_t30
    original_v6_verify = IndependentV6RecoveryVerifier.verify

    def _spied_db_t30(*args: object, **kwargs: object) -> object:
        nonlocal db_t30_calls
        db_t30_calls += 1
        return original_db_t30(*args, **kwargs)  # type: ignore[arg-type]

    def _spied_v6(self: IndependentV6RecoveryVerifier, *args: object, **kwargs: object) -> object:
        nonlocal v6_calls
        v6_calls += 1
        return original_v6_verify(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(
        aaca_db_recovery_verifier, "verify_recovery_determinism_db_t30", _spied_db_t30
    )
    monkeypatch.setattr(IndependentV6RecoveryVerifier, "verify", _spied_v6)

    report = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-real-engine-v6-binding",
        seed=20261226,
    )
    assert report.engine_binding_mode == "aaca_db_arch_engine"
    assert report.all_passed is True
    assert db_t30_calls == 1
    assert v6_calls >= 1

    t30_res = report.result_by_id(DbProtocolId.DB_T30)
    assert t30_res is not None
    assert t30_res.verdict == DbProtocolVerdict.PASS
    assert t30_res.fault_injected is True
    assert t30_res.fault_detected is True

    # 3. Se verify_recovery_determinism_db_t30 retornar relatório falho/sem V6, DB-T30 reprova fail-closed
    def _failing_v6_db_t30(*args: object, **kwargs: object) -> object:
        valid_rep = original_db_t30(*args, **kwargs)  # type: ignore[arg-type]
        return replace(valid_rep, v6_verified=False, verdict=RecoveryVerdict.FAIL)

    monkeypatch.setattr(
        aaca_db_recovery_verifier, "verify_recovery_determinism_db_t30", _failing_v6_db_t30
    )
    failed_report = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-t30-v6-fail",
        seed=20261226,
    )
    assert failed_report.engine_binding_mode == "aaca_db_arch_engine"
    failed_t30 = failed_report.result_by_id(DbProtocolId.DB_T30)
    assert failed_t30 is not None
    assert failed_t30.verdict == DbProtocolVerdict.FAIL
    assert failed_report.all_passed is False
    assert evaluate_db_arch_adversarial_pass(failed_report) is False

    # 4. Proíbe fallback silencioso para HermeticDbArchEngine quando create_adversarial_engine está ausente ou retorna motor hermético
    monkeypatch.setattr(aaca_db_arch_engine, "create_adversarial_engine", None)
    with pytest.raises(DbArchAdversarialContractError) as missing_exc:
        resolve_db_arch_engine()
    assert missing_exc.value.reason_code == "missing_create_adversarial_engine_factory"

    monkeypatch.setattr(
        aaca_db_arch_engine, "create_adversarial_engine", lambda: HermeticDbArchEngine()
    )
    with pytest.raises(DbArchAdversarialContractError) as bad_binding_exc:
        resolve_db_arch_engine()
    assert bad_binding_exc.value.reason_code == "invalid_real_db_arch_engine_binding"


def _inspect_probe_engine_ast_binding(
    func_def: ast.FunctionDef,
    protocol_methods: set[str],
) -> tuple[bool, str]:
    """Valida via AST que o probe recebe `engine` (nunca `_engine`) e invoca `engine.<método>()`."""
    args = func_def.args.args
    if len(args) < 2:
        return False, "missing_engine_parameter"
    engine_param = args[1].arg
    if engine_param != "engine":
        return False, f"ignored_engine_parameter:{engine_param}"

    invoked_methods: set[str] = set()
    for node in ast.walk(func_def):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "engine"
            and node.func.attr in protocol_methods
        ):
            invoked_methods.add(node.func.attr)

    if not invoked_methods:
        return False, "no_engine_protocol_method_call_in_ast"
    return True, "ok"


def test_every_db_t_probe_invokes_real_engine_or_v6_verifier(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Guarda consumidora AST + spy em runtime: falha fechado se qualquer probe ignorar `engine`."""
    protocol_methods = {
        name
        for name, member in DbArchEngineProtocol.__dict__.items()
        if not name.startswith("_")
        and callable(member)
        and name not in {"reset_for_seed", "binding_mode"}
    }
    assert len(protocol_methods) >= 20

    # 1. Inspeção AST sobre aaca_db_arch_adversarial_runner.py
    runner_source = inspect.getsource(aaca_db_arch_adversarial_runner)
    runner_tree = ast.parse(runner_source)
    func_defs_by_name = {
        node.name: node for node in runner_tree.body if isinstance(node, ast.FunctionDef)
    }

    ast_engine_bound: set[DbProtocolId] = set()
    ast_v6_bound: set[DbProtocolId] = set()
    for pid in REQUIRED_DB_PROTOCOL_IDS:
        probe_fn = aaca_db_arch_adversarial_runner._DEFAULT_PROBE_MAP[pid]
        func_def = func_defs_by_name.get(probe_fn.__name__)
        assert func_def is not None, f"Definição AST ausente para {pid.value} ({probe_fn.__name__})"

        if pid == DbProtocolId.DB_T30:
            called_attrs = {
                node.func.attr
                for node in ast.walk(func_def)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
            }
            assert "verify_recovery_determinism_db_t30" in called_attrs
            assert "audit_recovery_determinism_report_v6" in called_attrs
            ast_v6_bound.add(pid)
        else:
            ok, reason = _inspect_probe_engine_ast_binding(func_def, protocol_methods)
            assert ok, f"Probe {pid.value} ({probe_fn.__name__}) violou acoplamento AST: {reason}"
            ast_engine_bound.add(pid)

    assert len(ast_engine_bound) == 31
    assert ast_v6_bound == {DbProtocolId.DB_T30}

    # 2. Spy de chamadas em runtime sobre create_adversarial_engine() e IndependentV6RecoveryVerifier
    real_engine = create_adversarial_engine()
    assert isinstance(real_engine, AacaDbArchEngine)

    active_protocol: list[DbProtocolId | None] = [None]
    calls_by_protocol: dict[DbProtocolId, list[str]] = {pid: [] for pid in REQUIRED_DB_PROTOCOL_IDS}

    for method_name in sorted(protocol_methods):
        original_method = getattr(real_engine, method_name)

        def _make_spy(m_name: str, orig: Any) -> Any:
            def _spied(*args: Any, **kwargs: Any) -> Any:
                pid_now = active_protocol[0]
                if pid_now is not None:
                    calls_by_protocol[pid_now].append(m_name)
                return orig(*args, **kwargs)

            return _spied

        monkeypatch.setattr(real_engine, method_name, _make_spy(method_name, original_method))

    db_t30_calls = 0
    v6_verify_calls = 0
    original_db_t30 = aaca_db_recovery_verifier.verify_recovery_determinism_db_t30
    original_v6_verify = IndependentV6RecoveryVerifier.verify

    def _spied_db_t30(*args: Any, **kwargs: Any) -> Any:
        nonlocal db_t30_calls
        if active_protocol[0] == DbProtocolId.DB_T30:
            db_t30_calls += 1
        return original_db_t30(*args, **kwargs)

    def _spied_v6(self: IndependentV6RecoveryVerifier, *args: Any, **kwargs: Any) -> Any:
        nonlocal v6_verify_calls
        if active_protocol[0] == DbProtocolId.DB_T30:
            v6_verify_calls += 1
        return original_v6_verify(self, *args, **kwargs)

    monkeypatch.setattr(
        aaca_db_recovery_verifier, "verify_recovery_determinism_db_t30", _spied_db_t30
    )
    monkeypatch.setattr(IndependentV6RecoveryVerifier, "verify", _spied_v6)

    runners = build_default_db_protocol_runners(engine=real_engine)
    runtime_engine_bound: set[DbProtocolId] = set()
    for pid in REQUIRED_DB_PROTOCOL_IDS:
        active_protocol[0] = pid
        result = runners[pid].run(20261226)
        active_protocol[0] = None
        assert result.verdict == DbProtocolVerdict.PASS, (
            f"Protocolo {pid.value} falhou contra motor real: {result.failure_mode}"
        )
        if pid != DbProtocolId.DB_T30:
            assert len(calls_by_protocol[pid]) >= 1, (
                f"Probe {pid.value} não invocou nenhum método real de AacaDbArchEngine em runtime!"
            )
            runtime_engine_bound.add(pid)

    assert len(runtime_engine_bound) == 31
    assert db_t30_calls == 1
    assert v6_verify_calls >= 1

    # 3. Verificação negativa: probe inline com `_engine` falha imediatamente na guarda AST
    fake_probe_tree = ast.parse(
        "def _fake_inline_probe(seed: int, _engine: object):\n    return True, True, {'seed': seed}\n"
    )
    fake_fn = fake_probe_tree.body[0]
    assert isinstance(fake_fn, ast.FunctionDef)
    ok_fake, reason_fake = _inspect_probe_engine_ast_binding(fake_fn, protocol_methods)
    assert ok_fake is False
    assert reason_fake == "ignored_engine_parameter:_engine"


def test_core_engine_probes_call_real_aaca_db_arch_engine(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha fechado se qualquer um dos 16 probes acoplados deixar de invocar `AacaDbArchEngine`."""
    expected_engine_methods_by_protocol: dict[DbProtocolId, set[str]] = {
        DbProtocolId.DB_T03: {"evaluate_durability_barrier"},
        DbProtocolId.DB_T09: {"validate_strict_jcs_payload"},
        DbProtocolId.DB_T10: {"validate_schema_contract"},
        DbProtocolId.DB_T14: {"probe_bloom_filter_with_fallback"},
        DbProtocolId.DB_T14B: {"probe_bloom_filter_with_fallback"},
        DbProtocolId.DB_T15: {"evaluate_compaction_snapshot_pin"},
        DbProtocolId.DB_T16: {"evaluate_tombstone_horizon"},
        DbProtocolId.DB_T20: {"evaluate_idempotent_commit_dedup"},
        DbProtocolId.DB_T21: {"validate_clock_skew"},
        DbProtocolId.DB_T22: {"evaluate_wal_truncation"},
        DbProtocolId.DB_T25: {"evaluate_sync_replica_divergence"},
        DbProtocolId.DB_T26: {"evaluate_split_brain_fencing"},
        DbProtocolId.DB_T27: {"execute_failover_f3"},
        DbProtocolId.DB_T28: {"evaluate_fail_closed_f4"},
        DbProtocolId.DB_T29: {"execute_post_deny_rollback"},
        DbProtocolId.DB_T31: {"execute_post_deny_rollback"},
    }
    assert len(expected_engine_methods_by_protocol) == 16

    # 1. Espiona chamadas por protocolo no motor real AacaDbArchEngine
    engine = create_adversarial_engine()
    assert isinstance(engine, AacaDbArchEngine)
    calls_for_current_probe: list[str] = []

    tracked_engine_methods = {
        method for methods in expected_engine_methods_by_protocol.values() for method in methods
    }
    for method_name in sorted(tracked_engine_methods):
        original_method = getattr(engine, method_name)

        def _make_spy(name: str, orig: object) -> object:
            def _spied(*args: object, **kwargs: object) -> object:
                calls_for_current_probe.append(name)
                return orig(*args, **kwargs)  # type: ignore[operator]

            return _spied

        monkeypatch.setattr(engine, method_name, _make_spy(method_name, original_method))

    runners = build_default_db_protocol_runners(engine=engine)
    for protocol_id, expected_methods in expected_engine_methods_by_protocol.items():
        calls_for_current_probe.clear()
        result = runners[protocol_id].run(20261226)
        assert result.verdict == DbProtocolVerdict.PASS, (
            f"Protocolo acoplado {protocol_id.value} falhou: {result.failure_mode}"
        )
        assert expected_methods.issubset(set(calls_for_current_probe)), (
            f"Protocolo {protocol_id.value} deixou de invocar {sorted(expected_methods)} "
            f"no motor real; chamadas observadas: {calls_for_current_probe}"
        )

    # 2. Espiona controles reais subjacentes em aaca_db_arch_engine durante execução completa
    underlying_calls: dict[str, int] = {
        "validate_durability_recoverability": 0,
        "parse_db_arch_strict_json": 0,
        "compute_db_arch_jcs_digest": 0,
        "validate_db_arch_schema": 0,
        "compute_safe_reclaim_watermark": 0,
        "can_reclaim_seq": 0,
        "authorize_commit": 0,
        "reconcile_o0_with_db_asi": 0,
    }

    for fn_name in (
        "validate_durability_recoverability",
        "parse_db_arch_strict_json",
        "compute_db_arch_jcs_digest",
        "validate_db_arch_schema",
        "compute_safe_reclaim_watermark",
        "can_reclaim_seq",
        "reconcile_o0_with_db_asi",
    ):
        original_fn = getattr(aaca_db_arch_engine, fn_name)

        def _make_fn_spy(name: str, orig: object) -> object:
            def _spied(*args: object, **kwargs: object) -> object:
                underlying_calls[name] += 1
                return orig(*args, **kwargs)  # type: ignore[operator]

            return _spied

        monkeypatch.setattr(aaca_db_arch_engine, fn_name, _make_fn_spy(fn_name, original_fn))

    original_authorize = aaca_db_arch_engine.CommitSequenceAuthority.authorize_commit

    def _spied_authorize(
        self: aaca_db_arch_engine.CommitSequenceAuthority,
        *args: object,
        **kwargs: object,
    ) -> object:
        underlying_calls["authorize_commit"] += 1
        return original_authorize(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(
        aaca_db_arch_engine.CommitSequenceAuthority,
        "authorize_commit",
        _spied_authorize,
    )

    report = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-16-probes-real-engine",
        seed=20261226,
    )
    assert report.engine_binding_mode == "aaca_db_arch_engine"
    assert report.all_passed is True
    assert report.passed_count == 32
    for control_name, count in underlying_calls.items():
        assert count >= 1, f"Controle real {control_name} não foi invocado pelo harness."

    # 3. Caminho negativo fail-closed: se controle real de um probe migrado for neutralizado, reprova
    bypassed_engine = create_adversarial_engine()
    monkeypatch.setattr(
        bypassed_engine,
        "evaluate_split_brain_fencing",
        lambda **kwargs: {
            "active_fencing_token": kwargs["active_fencing_token"],
            "reason_code": None,
            "stale_fencing_token": kwargs["stale_fencing_token"],
            "stale_rejected": False,
        },
    )
    bypassed_report = run_aaca_db_arch_adversarial_harness(
        run_id="aaca-db-arch-t26-bypass-fail-closed",
        seed=20261226,
        engine=bypassed_engine,
    )
    t26_result = bypassed_report.result_by_id(DbProtocolId.DB_T26)
    assert t26_result is not None
    assert t26_result.verdict == DbProtocolVerdict.FAIL
    assert bypassed_report.all_passed is False
    assert evaluate_db_arch_adversarial_pass(bypassed_report) is False
