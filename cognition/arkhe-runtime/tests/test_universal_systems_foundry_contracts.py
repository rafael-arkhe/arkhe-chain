"""Testes determinísticos fail-closed para Universal Systems Foundry Fase 1 (`F1`).

Cobertura normativa (Seção 9 — Cenários 1, 2, 3, 9 e 12):
- Cenário 1: Schema aberto rejeitado (`additionalProperties: false` recursivo nos 9 schemas
  Draft 2020-12 + resolução estritamente offline via `referencing.Registry`);
- Cenário 2: `USF-I02` menor privilégio (`granted ⊆ approved ∩ requested`, declaração nunca
  concede permissão, política ausente/negada/revogada falha fechada);
- Cenário 3: `USF-PC-COMPAT` (`PC` incompatível por direção, tipo, `schema_ref`, interseção
  SemVer disjunta, semântica de entrega, limite de payload ou política negada/ausente);
- Cenário 9: Mutação de 1 byte no payload invalida automaticamente `VERIFIED`/`HOMOLOGATED ->
  IMPLEMENTED`, bloqueio terminal absoluto de `REVOKED`, bloqueio de pulo `IMPLEMENTED -> VERIFIED`
  e bloqueio de auto-homologação;
- Cenário 12: Canonicalização `USF-CANON-1` (NFC + JCS reutilizando `experiment_contract`,
  reordenação produz digest idêntico, rejeição fail-closed de chaves duplicadas, strings NFD,
  constantes não finitas e inteiros fora de `±(2^53-1)`).
"""

from __future__ import annotations

import copy
from typing import Any

import pytest
import referencing.exceptions
from arkhe_runtime.experiment_contract import jcs_canonical_bytes, sha256_jcs_canonical
from arkhe_runtime.universal_systems_foundry_contracts import (
    ERR_CANONICALIZATION_FAILED,
    ERR_DIGEST_MISMATCH,
    ERR_DUPLICATE_KEY,
    ERR_LEAST_PRIVILEGE_VIOLATION,
    ERR_LIFECYCLE_INVALID_TRANSITION,
    ERR_LIFECYCLE_MISSING_EVIDENCE,
    ERR_LIFECYCLE_REVOKED_TERMINAL,
    ERR_NON_NFC_INPUT,
    ERR_OFFLINE_REF_BLOCKED,
    ERR_OPEN_SCHEMA_FORBIDDEN,
    ERR_POLICY_DENIED,
    ERR_POLICY_REVOKED,
    ERR_PORT_DELIVERY_SEMANTICS_MISMATCH,
    ERR_PORT_DIRECTION_MISMATCH,
    ERR_PORT_PAYLOAD_LIMIT_EXCEEDED,
    ERR_PORT_POLICY_DENIED,
    ERR_PORT_SCHEMA_REF_MISMATCH,
    ERR_PORT_SEMVER_DISJOINT,
    ERR_PORT_TYPE_MISMATCH,
    ERR_SCHEMA_VALIDATION,
    ERR_SEMVER_INVALID,
    ERR_UNSAFE_INTEGER,
    EVC,
    PC,
    USF_MAX_SAFE_INT,
    DeliverySemantics,
    EpistemicClaim,
    LifecycleState,
    LifecycleStateMachine,
    OfflineUsfSchemaValidator,
    PolicyDecision,
    PolicyOutcome,
    PortDirection,
    UsfContractError,
    assert_port_compatibility,
    assert_schema_is_closed,
    build_usf_schema_registry,
    canonicalize_usf_payload,
    check_port_compatibility,
    compute_usf_content_digest,
    enforce_least_privilege,
    get_usf_schema,
    intersect_semver_ranges,
    list_usf_schema_names,
    parse_strict_usf_json,
    validate_usf_document,
)

# =============================================================================
# Fixtures Determinísticas
# =============================================================================

DIGEST_A = "a" * 64
DIGEST_B = "b" * 64
DIGEST_C = "c" * 64
DIGEST_D = "d" * 64
TIMESTAMP_UTC = "2026-12-27T12:00:00Z"
EXPIRES_UTC = "2026-12-27T13:00:00Z"


def _make_pc_dict(*, direction: str = "OUTPUT", port_id: str = "port.bin.out") -> dict[str, Any]:
    return {
        "port_id": port_id,
        "direction": direction,
        "data_type": "usf.binary.riscv32",
        "schema_ref": "https://arkhe.io/schemas/usf/v0.1/payload/riscv32.json",
        "semver_range": ">=1.0.0,<2.0.0",
        "transport": "local_ipc_pipe",
        "delivery_semantics": "AT_LEAST_ONCE",
        "authentication_required": True,
        "authorization_scope": "lab:exec:binary",
        "maximum_payload_bytes": 65536,
        "timeout_ms": 5000,
        "failure_semantics": "fail_closed_abort",
    }


def _make_ucc_dict() -> dict[str, Any]:
    return {
        "component_id": "usf.core.cpu-emulator",
        "component_type": "emulator",
        "display_name": "Emulador RISC-V 32-bit",
        "version": "0.1.0",
        "contract_version": "0.1.0",
        "plane": "P2",
        "trust_zone": "Z3",
        "implementation_ref": "git://arkhe/labs/lab-11@deadbeef",
        "source_digest": DIGEST_A,
        "build_profile": "deterministic-wasm32",
        "inputs": [_make_pc_dict(direction="INPUT", port_id="port.bin.in")],
        "outputs": [_make_pc_dict(direction="OUTPUT", port_id="port.trace.out")],
        "dependencies": [
            {
                "component_id": "usf.core.memory-allocator",
                "kind": "H",
                "version_range": ">=0.1.0,<1.0.0",
                "interface_ref": "malloc_api_v1",
            }
        ],
        "capabilities": [
            {"name": "deterministic_execution", "claim": "DECLARED"},
        ],
        "requested_permissions": ["filesystem:read_only:/workspace"],
        "execution_model": "wasm_sandbox",
        "resource_limits": {"cpu_ms": 100, "memory_mb": 512, "disk_mb": 64},
        "health_contract": "health://usf/lab-11/v1",
        "test_profile": "conformance-c1",
        "evidence_refs": ["evc-001"],
        "lifecycle_state": "SPECIFIED",
    }


def _make_ec_dict() -> dict[str, Any]:
    return {
        "execution_id": "exec-001",
        "component_id": "usf.core.cpu-emulator",
        "artifact_digest": DIGEST_B,
        "runtime": "wasmtime-v1",
        "target_arch": "wasm32",
        "trust_zone": "Z3",
        "inputs": ["port.bin.in"],
        "expected_outputs": ["port.trace.out"],
        "requested_permissions": ["filesystem:read_only:/workspace"],
        "resource_limits": {"cpu_ms": 100, "memory_mb": 512, "disk_mb": 64},
        "timeout_ms": 5000,
        "termination_policy": "sigkill_after_grace",
        "network_policy": "deny_all",
        "filesystem_policy": "ro:/workspace",
        "persistence_policy": "ephemeral",
        "observability_policy": "structured_audit_events",
    }


def _valid_documents_by_schema() -> dict[str, dict[str, Any]]:
    ucc = _make_ucc_dict()
    ec = _make_ec_dict()
    return {
        "UCC": ucc,
        "PC": _make_pc_dict(),
        "EC": ec,
        "AC": {
            "artifact_id": "art-001",
            "component_id": "usf.core.cpu-emulator",
            "artifact_type": "wasm_module",
            "version": "0.1.0",
            "content_digest": DIGEST_B,
            "source_ref": "git://arkhe/labs/lab-11@deadbeef",
            "dependencies": ["art-000"],
            "build_process_ref": "build-001",
            "build_environment_digest": DIGEST_C,
            "test_refs": ["test-001"],
            "verification_state": "IMPLEMENTED",
            "retention_policy": "keep-90d",
            "signature": None,
        },
        "EVC": {
            "evidence_id": "evc-001",
            "subject_ref": "usf.core.cpu-emulator",
            "subject_digest": DIGEST_B,
            "claim": "VERIFIED",
            "method": "deterministic_conformance_suite",
            "environment_digest": DIGEST_C,
            "executor_identity": "usf://execution/WORKER/w-01",
            "independent_verifier": "usf://evidence/VERIFIER/v-01",
            "inputs_digest": DIGEST_A,
            "outputs_digest": DIGEST_D,
            "timestamp_utc": TIMESTAMP_UTC,
            "verdict": "PASS",
            "limitations": ["emulated_execution_only"],
            "signature": None,
            "parent_evidence_refs": [],
        },
        "PolicyDecision": {
            "decision_id": "pol-dec-001",
            "policy_id": "policy-usf-default-v1",
            "principal_id": "usf://execution/COMPONENT/USF-CORE-001",
            "action": "component.execute",
            "resource_ref": "usf.core.cpu-emulator",
            "outcome": "ALLOW",
            "approved_permissions": ["filesystem:read_only:/workspace"],
            "denied_permissions": ["network:egress"],
            "issued_at_utc": TIMESTAMP_UTC,
            "expires_at_utc": EXPIRES_UTC,
            "revoked": False,
            "reason_code": "POLICY_ALLOW_SCOPED",
        },
        "LifecycleTransition": {
            "transition_id": "tr-001",
            "subject_ref": "usf.core.cpu-emulator",
            "from_state": "DRAFT",
            "to_state": "SPECIFIED",
            "actor_id": "usf://control/ORCHESTRATOR/orch-01",
            "policy_decision_id": "pol-dec-001",
            "content_digest": DIGEST_B,
            "previous_content_digest": None,
            "evidence_refs": [],
            "timestamp_utc": TIMESTAMP_UTC,
            "causal_seq": 1,
            "reason_code": "CONTRACT_VALIDATED",
            "automated_invalidation": False,
        },
        "EventEnvelope": {
            "event_id": "evt-001",
            "event_type": "CONTRACT_VALIDATED",
            "event_schema_version": "0.1.0",
            "actor_id": "usf://control/ORCHESTRATOR/orch-01",
            "subject_ref": "usf.core.cpu-emulator",
            "operation_id": "op-001",
            "idempotency_key": "idem-001",
            "timestamp_utc": TIMESTAMP_UTC,
            "correlation_id": "corr-001",
            "causation_id": None,
            "payload_digest": DIGEST_A,
            "previous_event_digest": None,
            "signature": None,
        },
        "LabManifest": {
            "lab_id": "LAB-11",
            "name": "CPU Emulator",
            "family": "Core",
            "plane": "P2",
            "trust_zone": "Z3",
            "component_contract": ucc,
            "execution_contract": ec,
            "dependencies": [
                {
                    "component_id": "usf.core.memory-allocator",
                    "kind": "H",
                    "version_range": ">=0.1.0,<1.0.0",
                    "interface_ref": "malloc_api_v1",
                }
            ],
            "lifecycle_state": "SPECIFIED",
            "manifest_version": "0.1.0",
        },
    }


def _make_allow_policy(
    *,
    approved: tuple[str, ...] = ("filesystem:read_only:/workspace",),
    denied: tuple[str, ...] = ("network:egress",),
    outcome: PolicyOutcome = PolicyOutcome.ALLOW,
    revoked: bool = False,
) -> PolicyDecision:
    return PolicyDecision(
        decision_id="pol-dec-001",
        policy_id="policy-usf-v1",
        principal_id="usf://execution/COMPONENT/USF-CORE-001",
        action="component.connect",
        resource_ref="usf.core.cpu-emulator",
        outcome=outcome,
        approved_permissions=approved,
        denied_permissions=denied,
        issued_at_utc=TIMESTAMP_UTC,
        expires_at_utc=EXPIRES_UTC,
        revoked=revoked,
        reason_code="POLICY_ALLOW_SCOPED" if outcome is PolicyOutcome.ALLOW else "POLICY_DENIED",
    )


def _make_port(
    *,
    port_id: str = "port.out",
    direction: PortDirection = PortDirection.OUTPUT,
    data_type: str = "usf.binary.riscv32",
    schema_ref: str = "https://arkhe.io/schemas/usf/v0.1/payload/riscv32.json",
    semver_range: str = ">=1.2.0,<2.0.0",
    delivery_semantics: DeliverySemantics = DeliverySemantics.AT_LEAST_ONCE,
    maximum_payload_bytes: int = 65536,
) -> PC:
    return PC(
        port_id=port_id,
        direction=direction,
        data_type=data_type,
        schema_ref=schema_ref,
        semver_range=semver_range,
        transport="local_ipc_pipe",
        delivery_semantics=delivery_semantics,
        authentication_required=True,
        authorization_scope="lab:exec:binary",
        maximum_payload_bytes=maximum_payload_bytes,
        timeout_ms=5000,
        failure_semantics="fail_closed_abort",
    )


def _make_evidence(
    *,
    subject_ref: str = "usf.core.cpu-emulator",
    subject_digest: str = DIGEST_B,
    verdict: str = "PASS",
    executor_identity: str = "usf://execution/WORKER/w-01",
    independent_verifier: str | None = "usf://evidence/VERIFIER/v-01",
) -> EVC:
    from arkhe_runtime.universal_systems_foundry_contracts import Verdict

    return EVC(
        evidence_id="evc-001",
        subject_ref=subject_ref,
        subject_digest=subject_digest,
        claim=EpistemicClaim.VERIFIED,
        method="deterministic_conformance_suite",
        environment_digest=DIGEST_C,
        executor_identity=executor_identity,
        independent_verifier=independent_verifier,
        inputs_digest=DIGEST_A,
        outputs_digest=DIGEST_D,
        timestamp_utc=TIMESTAMP_UTC,
        verdict=Verdict(verdict),
        limitations=("emulated_execution_only",),
    )


# =============================================================================
# Cenário 1 — Schemas Fechados (`additionalProperties: false`) e Registry Offline
# =============================================================================


def test_scenario_01_all_nine_schemas_are_closed_and_validate_offline() -> None:
    """Os 9 JSON Schemas Draft 2020-12 devem ser fechados e validar `$ref` estritamente offline."""
    names = list_usf_schema_names()
    assert len(names) == 9
    assert set(names) == {
        "UCC",
        "PC",
        "EC",
        "AC",
        "EVC",
        "PolicyDecision",
        "LifecycleTransition",
        "EventEnvelope",
        "LabManifest",
    }

    validator = OfflineUsfSchemaValidator()
    docs = _valid_documents_by_schema()
    for schema_name in names:
        schema = get_usf_schema(schema_name)
        assert_schema_is_closed(schema, path=f"${schema_name}")
        validator.validate(schema_name, docs[schema_name])


@pytest.mark.parametrize(
    "schema_name",
    [
        "UCC",
        "PC",
        "EC",
        "AC",
        "EVC",
        "PolicyDecision",
        "LifecycleTransition",
        "EventEnvelope",
        "LabManifest",
    ],
)
def test_scenario_01_rejects_unknown_extra_field_on_every_closed_schema(
    schema_name: str,
) -> None:
    """Teste consumidor fail-closed: campo extra não declarado deve falhar nos 9 schemas."""
    doc = copy.deepcopy(_valid_documents_by_schema()[schema_name])
    doc["unexpected_injected_field"] = "forbidden"

    with pytest.raises(UsfContractError) as exc_info:
        validate_usf_document(schema_name, doc)

    assert exc_info.value.error_code == ERR_SCHEMA_VALIDATION


def test_scenario_01_rejects_open_schema_definition_fail_closed() -> None:
    """Schema aberto (`additionalProperties: true` ou omitido) deve ser rejeitado com `ERR_OPEN_SCHEMA_FORBIDDEN`."""
    open_schema = {
        "type": "object",
        "additionalProperties": True,
        "properties": {"id": {"type": "string"}},
    }
    with pytest.raises(UsfContractError) as exc_info:
        assert_schema_is_closed(open_schema)
    assert exc_info.value.error_code == ERR_OPEN_SCHEMA_FORBIDDEN

    omitted_nested_schema = {
        "type": "object",
        "additionalProperties": False,
        "properties": {
            "nested": {
                "type": "object",
                "properties": {"x": {"type": "integer"}},
            }
        },
    }
    with pytest.raises(UsfContractError) as exc_info_nested:
        assert_schema_is_closed(omitted_nested_schema)
    assert exc_info_nested.value.error_code == ERR_OPEN_SCHEMA_FORBIDDEN


def test_scenario_01_offline_registry_blocks_external_network_ref() -> None:
    """`referencing.Registry` offline deve bloquear qualquer tentativa de resolver URI externa."""
    registry = build_usf_schema_registry()
    with pytest.raises(referencing.exceptions.Unretrievable) as exc_info:
        registry.get_or_retrieve("https://evil.example.invalid/external.schema.json")
    assert isinstance(exc_info.value.__cause__, UsfContractError)
    assert exc_info.value.__cause__.error_code == ERR_OFFLINE_REF_BLOCKED


# =============================================================================
# Cenário 2 — `USF-I02` Menor Privilégio (`granted ⊆ approved ∩ requested`)
# =============================================================================


def test_scenario_02_usf_i02_least_privilege_allows_strict_subset() -> None:
    """Permissões concedidas dentro de `approved ∩ requested` sob política ALLOW são aceitas."""
    policy = _make_allow_policy(
        approved=("filesystem:read_only:/workspace", "clock:monotonic"),
        denied=("network:egress",),
    )
    granted = enforce_least_privilege(
        requested_permissions=("filesystem:read_only:/workspace", "clock:monotonic"),
        granted_permissions=("filesystem:read_only:/workspace",),
        policy_decision=policy,
    )
    assert granted == ("filesystem:read_only:/workspace",)


def test_scenario_02_usf_i02_rejects_unapproved_or_escalated_permission() -> None:
    """Teste consumidor fail-closed: concessão acima do aprovado pela política falha com `ERR_LEAST_PRIVILEGE_VIOLATION`."""
    policy = _make_allow_policy(approved=("filesystem:read_only:/workspace",))

    with pytest.raises(UsfContractError) as exc_info:
        enforce_least_privilege(
            requested_permissions=("filesystem:read_only:/workspace", "host:root"),
            granted_permissions=("filesystem:read_only:/workspace", "host:root"),
            policy_decision=policy,
        )
    assert exc_info.value.error_code == ERR_LEAST_PRIVILEGE_VIOLATION
    assert exc_info.value.invariant == "USF-I02"


def test_scenario_02_usf_i02_declaration_without_policy_or_revoked_fails_closed() -> None:
    """Declaração sem PolicyDecision, política DENY ou revogada falha fechada (`USF-I14` / `USF-I18`)."""
    with pytest.raises(UsfContractError) as exc_none:
        enforce_least_privilege(
            requested_permissions=("filesystem:read_only:/workspace",),
            granted_permissions=("filesystem:read_only:/workspace",),
            policy_decision=None,
        )
    assert exc_none.value.error_code == ERR_POLICY_DENIED

    denied_policy = _make_allow_policy(outcome=PolicyOutcome.DENY)
    with pytest.raises(UsfContractError) as exc_deny:
        enforce_least_privilege(
            requested_permissions=("filesystem:read_only:/workspace",),
            granted_permissions=("filesystem:read_only:/workspace",),
            policy_decision=denied_policy,
        )
    assert exc_deny.value.error_code == ERR_POLICY_DENIED

    revoked_policy = _make_allow_policy(revoked=True)
    with pytest.raises(UsfContractError) as exc_revoked:
        enforce_least_privilege(
            requested_permissions=("filesystem:read_only:/workspace",),
            granted_permissions=("filesystem:read_only:/workspace",),
            policy_decision=revoked_policy,
        )
    assert exc_revoked.value.error_code == ERR_POLICY_REVOKED


# =============================================================================
# Cenário 3 — `USF-PC-COMPAT` (`PC` incompatível)
# =============================================================================


def test_scenario_03_port_compatibility_passes_when_all_five_guards_hold() -> None:
    """Portas complementares com mesmo tipo, `schema_ref`, interseção SemVer e política ALLOW são compatíveis."""
    out_port = _make_port(
        port_id="compiler.bin.out",
        direction=PortDirection.OUTPUT,
        semver_range=">=1.2.0,<2.0.0",
    )
    in_port = _make_port(
        port_id="emulator.bin.in",
        direction=PortDirection.INPUT,
        semver_range="^1.5.0",
    )
    result = assert_port_compatibility(out_port, in_port, policy_decision=_make_allow_policy())
    assert result.compatible is True
    assert result.error_codes == ()
    assert result.negotiated_semver_range == ">=1.5.0,<2.0.0"


def test_scenario_03_port_incompatible_direction_type_schema_semver_and_policy() -> None:
    """Teste consumidor fail-closed: cada guarda de `USF-PC-COMPAT` rejeita incompatibilidade."""
    policy = _make_allow_policy()
    out_port = _make_port(port_id="p.out", direction=PortDirection.OUTPUT)
    in_port = _make_port(port_id="p.in", direction=PortDirection.INPUT)

    # 1. Mesma direção (OUTPUT + OUTPUT)
    res_dir = check_port_compatibility(out_port, out_port, policy_decision=policy)
    assert not res_dir.compatible
    assert ERR_PORT_DIRECTION_MISMATCH in res_dir.error_codes

    # 2. Tipo incompatível
    wrong_type = _make_port(
        port_id="p.in", direction=PortDirection.INPUT, data_type="usf.text.utf8"
    )
    res_type = check_port_compatibility(out_port, wrong_type, policy_decision=policy)
    assert not res_type.compatible
    assert ERR_PORT_TYPE_MISMATCH in res_type.error_codes

    # 3. schema_ref incompatível
    wrong_schema = _make_port(
        port_id="p.in",
        direction=PortDirection.INPUT,
        schema_ref="https://arkhe.io/schemas/usf/v0.1/payload/other.json",
    )
    res_schema = check_port_compatibility(out_port, wrong_schema, policy_decision=policy)
    assert not res_schema.compatible
    assert ERR_PORT_SCHEMA_REF_MISMATCH in res_schema.error_codes

    # 4. Interseção SemVer disjunta (inclusive fronteira exclusiva)
    disjoint_semver = _make_port(
        port_id="p.in", direction=PortDirection.INPUT, semver_range=">=2.0.0,<3.0.0"
    )
    res_semver = check_port_compatibility(out_port, disjoint_semver, policy_decision=policy)
    assert not res_semver.compatible
    assert ERR_PORT_SEMVER_DISJOINT in res_semver.error_codes
    assert intersect_semver_ranges("<=1.0.0", ">1.0.0") is None

    # 5. Política ausente ou negada (fail-closed)
    res_no_policy = check_port_compatibility(out_port, in_port, policy_decision=None)
    assert not res_no_policy.compatible
    assert ERR_PORT_POLICY_DENIED in res_no_policy.error_codes

    res_deny = check_port_compatibility(
        out_port, in_port, policy_decision=_make_allow_policy(outcome=PolicyOutcome.DENY)
    )
    assert not res_deny.compatible
    assert ERR_PORT_POLICY_DENIED in res_deny.error_codes

    # 6. Semântica de entrega e payload máximo
    strict_consumer = _make_port(
        port_id="p.in",
        direction=PortDirection.INPUT,
        delivery_semantics=DeliverySemantics.EXACTLY_ONCE,
        maximum_payload_bytes=1024,
    )
    res_delivery = check_port_compatibility(out_port, strict_consumer, policy_decision=policy)
    assert not res_delivery.compatible
    assert ERR_PORT_DELIVERY_SEMANTICS_MISMATCH in res_delivery.error_codes
    assert ERR_PORT_PAYLOAD_LIMIT_EXCEEDED in res_delivery.error_codes

    # 7. Expressão SemVer malformada ou wildcard implícito falha fechada
    bad_semver = _make_port(port_id="p.in", direction=PortDirection.INPUT, semver_range="*")
    res_bad_semver = check_port_compatibility(out_port, bad_semver, policy_decision=policy)
    assert not res_bad_semver.compatible
    assert ERR_SEMVER_INVALID in res_bad_semver.error_codes


# =============================================================================
# Cenário 9 — Mutação de 1 Byte e Máquina de Estados `LC` Fail-Closed
# =============================================================================


@pytest.mark.parametrize("starting_state", [LifecycleState.VERIFIED, LifecycleState.HOMOLOGATED])
def test_scenario_09_one_byte_mutation_auto_invalidates_to_implemented(
    starting_state: LifecycleState,
) -> None:
    """Mutação de 1 byte no payload altera `content_digest` e rebaixa automaticamente para `IMPLEMENTED`."""
    original_payload = _make_ucc_dict()
    mutated_payload = copy.deepcopy(original_payload)
    # Altera exatamente 1 byte no campo version ("0.1.0" -> "0.1.1")
    mutated_payload["version"] = "0.1.1"

    recorded_digest = compute_usf_content_digest(original_payload)
    observed_digest = compute_usf_content_digest(mutated_payload)
    assert recorded_digest != observed_digest

    machine = LifecycleStateMachine()
    transition = machine.transition(
        transition_id="tr-auto-inv-001",
        subject_ref="usf.core.cpu-emulator",
        current_state=starting_state,
        target_state=LifecycleState.HOMOLOGATED,
        actor_id="usf://control/ORCHESTRATOR/orch-01",
        policy_decision=_make_allow_policy(),
        recorded_content_digest=recorded_digest,
        observed_content_digest=observed_digest,
        timestamp_utc=TIMESTAMP_UTC,
        causal_seq=42,
        evidences=(_make_evidence(subject_digest=recorded_digest),),
    )

    assert transition.from_state is starting_state
    assert transition.to_state is LifecycleState.IMPLEMENTED
    assert transition.automated_invalidation is True
    assert transition.reason_code == ERR_DIGEST_MISMATCH
    assert transition.previous_content_digest == recorded_digest
    assert transition.content_digest == observed_digest


@pytest.mark.parametrize("target_state", list(LifecycleState))
def test_scenario_09_revoked_is_strictly_terminal(target_state: LifecycleState) -> None:
    """Teste consumidor fail-closed: `REVOKED` bloqueia qualquer transição de saída."""
    machine = LifecycleStateMachine()
    with pytest.raises(UsfContractError) as exc_info:
        machine.transition(
            transition_id="tr-revoked-attempt",
            subject_ref="usf.core.cpu-emulator",
            current_state=LifecycleState.REVOKED,
            target_state=target_state,
            actor_id="usf://control/ORCHESTRATOR/orch-01",
            policy_decision=_make_allow_policy(),
            recorded_content_digest=DIGEST_B,
            observed_content_digest=DIGEST_B,
            timestamp_utc=TIMESTAMP_UTC,
            causal_seq=99,
            evidences=(_make_evidence(subject_digest=DIGEST_B),),
        )
    assert exc_info.value.error_code == ERR_LIFECYCLE_REVOKED_TERMINAL


def test_scenario_09_lifecycle_blocks_skip_to_verified_and_self_homologation() -> None:
    """Bloqueia pulo `IMPLEMENTED -> VERIFIED` e auto-homologação (`independent_verifier == executor`)."""
    machine = LifecycleStateMachine()
    policy = _make_allow_policy()

    # Pulo direto IMPLEMENTED -> VERIFIED proibido
    with pytest.raises(UsfContractError) as exc_skip:
        machine.transition(
            transition_id="tr-skip-001",
            subject_ref="usf.core.cpu-emulator",
            current_state=LifecycleState.IMPLEMENTED,
            target_state=LifecycleState.VERIFIED,
            actor_id="usf://control/ORCHESTRATOR/orch-01",
            policy_decision=policy,
            recorded_content_digest=DIGEST_B,
            observed_content_digest=DIGEST_B,
            timestamp_utc=TIMESTAMP_UTC,
            causal_seq=10,
            evidences=(_make_evidence(subject_digest=DIGEST_B),),
        )
    assert exc_skip.value.error_code == ERR_LIFECYCLE_INVALID_TRANSITION

    # VERIFICATION_PENDING -> VERIFIED exige evidência PASS vinculada ao digest
    with pytest.raises(UsfContractError) as exc_no_evc:
        machine.transition(
            transition_id="tr-no-evc-001",
            subject_ref="usf.core.cpu-emulator",
            current_state=LifecycleState.VERIFICATION_PENDING,
            target_state=LifecycleState.VERIFIED,
            actor_id="usf://control/ORCHESTRATOR/orch-01",
            policy_decision=policy,
            recorded_content_digest=DIGEST_B,
            observed_content_digest=DIGEST_B,
            timestamp_utc=TIMESTAMP_UTC,
            causal_seq=11,
            evidences=(_make_evidence(subject_digest=DIGEST_A),),
        )
    assert exc_no_evc.value.error_code == ERR_LIFECYCLE_MISSING_EVIDENCE

    # Auto-homologação proibida (executor == independent_verifier)
    self_evc = _make_evidence(
        subject_digest=DIGEST_B,
        executor_identity="usf://execution/WORKER/w-01",
        independent_verifier="usf://execution/WORKER/w-01",
    )
    with pytest.raises(UsfContractError) as exc_self:
        machine.transition(
            transition_id="tr-self-hom-001",
            subject_ref="usf.core.cpu-emulator",
            current_state=LifecycleState.VERIFIED,
            target_state=LifecycleState.HOMOLOGATED,
            actor_id="usf://control/ORCHESTRATOR/orch-01",
            policy_decision=policy,
            recorded_content_digest=DIGEST_B,
            observed_content_digest=DIGEST_B,
            timestamp_utc=TIMESTAMP_UTC,
            causal_seq=12,
            evidences=(self_evc,),
        )
    assert exc_self.value.error_code == ERR_LIFECYCLE_MISSING_EVIDENCE

    # Caminho feliz: VERIFIED -> HOMOLOGATED com verificador independente distinto
    homologated = machine.transition(
        transition_id="tr-hom-001",
        subject_ref="usf.core.cpu-emulator",
        current_state=LifecycleState.VERIFIED,
        target_state=LifecycleState.HOMOLOGATED,
        actor_id="usf://control/ORCHESTRATOR/orch-01",
        policy_decision=policy,
        recorded_content_digest=DIGEST_B,
        observed_content_digest=DIGEST_B,
        timestamp_utc=TIMESTAMP_UTC,
        causal_seq=13,
        evidences=(_make_evidence(subject_digest=DIGEST_B),),
    )
    assert homologated.to_state is LifecycleState.HOMOLOGATED
    assert homologated.automated_invalidation is False


# =============================================================================
# Cenário 12 — Canonicalização NFC + JCS (`USF-CANON-1`, Reuso `experiment_contract`)
# =============================================================================


def test_scenario_12_jcs_reordering_produces_identical_bytes_and_digest() -> None:
    """Reordenação de chaves e campos excluídos (`signature`, `content_digest`) preservam digest JCS."""
    doc_a = {
        "z_field": 2,
        "a_field": "caf\u00e9",
        "nested": {"b": True, "a": 1},
        "signature": "sig-1",
    }
    doc_b = {
        "nested": {"a": 1, "b": True},
        "a_field": "caf\u00e9",
        "z_field": 2,
        "content_digest": DIGEST_A,
    }

    bytes_a = canonicalize_usf_payload(doc_a, exclude_fields=("signature", "content_digest"))
    bytes_b = canonicalize_usf_payload(doc_b, exclude_fields=("signature", "content_digest"))
    assert bytes_a == bytes_b
    assert bytes_a == jcs_canonical_bytes(
        {"a_field": "caf\u00e9", "nested": {"a": 1, "b": True}, "z_field": 2}
    )

    digest_a = compute_usf_content_digest(doc_a)
    digest_b = compute_usf_content_digest(doc_b)
    assert digest_a == digest_b
    assert digest_a == sha256_jcs_canonical(
        {"a_field": "caf\u00e9", "nested": {"a": 1, "b": True}, "z_field": 2}
    )


def test_scenario_12_rejects_non_nfc_duplicate_keys_non_finite_and_unsafe_int() -> None:
    """Teste consumidor fail-closed: NFD, chave duplicada, NaN e inteiro > 2^53-1 são rejeitados."""
    # 1. String em NFD (não normalizada silenciosamente)
    nfd_raw = '{"label": "cafe\u0301"}'
    with pytest.raises(UsfContractError) as exc_nfd:
        parse_strict_usf_json(nfd_raw)
    assert exc_nfd.value.error_code == ERR_NON_NFC_INPUT

    # 2. Chave escapada em NFD via \uXXXX
    nfd_escaped_key = '{"cafe\\u0301": 1}'
    with pytest.raises(UsfContractError) as exc_nfd_key:
        parse_strict_usf_json(nfd_escaped_key)
    assert exc_nfd_key.value.error_code == ERR_NON_NFC_INPUT

    # 3. Chave duplicada
    with pytest.raises(UsfContractError) as exc_dup:
        parse_strict_usf_json('{"k": 1, "k": 2}')
    assert exc_dup.value.error_code == ERR_DUPLICATE_KEY

    # 4. Constante não finita (NaN)
    with pytest.raises(UsfContractError) as exc_nan:
        parse_strict_usf_json('{"v": NaN}')
    assert exc_nan.value.error_code == ERR_CANONICALIZATION_FAILED

    # 5. Inteiro fora do intervalo seguro JSON (±(2^53 - 1))
    with pytest.raises(UsfContractError) as exc_int:
        parse_strict_usf_json(f'{{"n": {USF_MAX_SAFE_INT + 1}}}')
    assert exc_int.value.error_code == ERR_UNSAFE_INTEGER
