"""Validação determinística offline da Fase 0 congelada da Universal Systems Foundry (USF v1.0-frozen)."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from jsonschema import Draft202012Validator, ValidationError
from referencing import Registry, Resource

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = REPO_ROOT / "schemas" / "usf"
REGISTRY_PATH = SCHEMAS_DIR / "registry.json"
ARCH_SPEC_PATH = (
    REPO_ROOT / "docs" / "specs" / "UNIVERSAL-SYSTEMS-FOUNDRY-ARCHITECTURE-v1.0-frozen.md"
)
CONTRACTS_SPEC_PATH = (
    REPO_ROOT / "docs" / "specs" / "UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md"
)

VALID_DIGEST_A = "sha256:" + "a" * 64
VALID_DIGEST_B = "sha256:" + "b" * 64
VALID_DIGEST_C = "sha256:" + "c" * 64
NULL_DIGEST = "sha256:" + "0" * 64

EXPECTED_CONTRACT_URNS = {
    "urn:usf:schema:usf.contract.ucc.v1",
    "urn:usf:schema:usf.contract.pc.v1",
    "urn:usf:schema:usf.contract.ec.v1",
    "urn:usf:schema:usf.contract.ac.v1",
    "urn:usf:schema:usf.contract.evc.v1",
    "urn:usf:schema:usf.contract.policy-decision.v1",
    "urn:usf:schema:usf.contract.lifecycle-transition.v1",
    "urn:usf:schema:usf.event.v1",
    "urn:usf:schema:usf.lab.manifest.v1",
}


def _forbid_network_retrieve(uri: str) -> Resource[Any]:
    raise RuntimeError(f"Resolução externa ou URN não registrada bloqueada (fail-closed): {uri}")


def _load_offline_registry() -> tuple[dict[str, Any], dict[str, dict[str, Any]], Registry[Any]]:
    registry_meta = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    schemas_by_urn: dict[str, dict[str, Any]] = {}
    resources: list[tuple[str, Resource[Any]]] = []

    for entry in registry_meta["schemas"]:
        schema_path = SCHEMAS_DIR / entry["file"]
        raw = schema_path.read_bytes()
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        assert digest == entry["sha256"], f"Digest SHA-256 divergente para {entry['file']}"
        schema_doc = json.loads(raw.decode("utf-8"))
        assert schema_doc["$id"] == entry["id"]
        schemas_by_urn[entry["id"]] = schema_doc
        resources.append((entry["id"], Resource.from_contents(schema_doc)))

    registry = Registry(retrieve=_forbid_network_retrieve).with_resources(resources)
    return registry_meta, schemas_by_urn, registry


def _validator_for(urn: str) -> Draft202012Validator:
    _, schemas_by_urn, registry = _load_offline_registry()
    return Draft202012Validator(schemas_by_urn[urn], registry=registry)


def _iter_object_schemas(node: Any, path: str = "$") -> list[tuple[str, dict[str, Any]]]:
    found: list[tuple[str, dict[str, Any]]] = []
    if isinstance(node, dict):
        if node.get("type") == "object":
            found.append((path, node))
        for key, value in node.items():
            found.extend(_iter_object_schemas(value, f"{path}.{key}"))
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            found.extend(_iter_object_schemas(item, f"{path}[{idx}]"))
    return found


def _sample_pc(direction: str = "INPUT", port_id: str = "port-source-in") -> dict[str, Any]:
    return {
        "contract_kind": "usf.contract.pc.v1",
        "contract_version": "1.0.0",
        "port_id": port_id,
        "direction": direction,
        "data_type": "application/x-usf-ir",
        "schema_uri": "urn:usf:schema:usf.contract.ac.v1",
        "schema_version": "1.0.0",
        "transport": "IPC_SOCKET",
        "delivery_semantics": "IDEMPOTENT_ORDERED",
        "authentication_requirement": "MTLS_PRINCIPAL",
        "authorization_requirement": "POLICY_ENGINE_EXPLICIT",
        "maximum_payload_bytes": 1048576,
        "timeout_policy_ms": 5000,
        "failure_semantics": "FAIL_CLOSED",
    }


def _sample_ucc(
    epistemic_claim: str = "VERIFIED", evidence_refs: list[str] | None = None
) -> dict[str, Any]:
    return {
        "contract_kind": "usf.contract.ucc.v1",
        "contract_version": "1.0.0",
        "component_id": "usf-comp-compiler-001",
        "lab_id": "LAB-06",
        "component_type": "TOOLCHAIN",
        "display_name": "USF Reference Compiler",
        "version": "1.0.0",
        "epistemic_claim": epistemic_claim,
        "implementation_ref": "git+https://example.invalid/usf/lab-06#deadbeef",
        "source_digest": VALID_DIGEST_A,
        "build_profile": "profile-hermetic-linux-x86_64",
        "inputs": [_sample_pc("INPUT", "port-source-in")],
        "outputs": [_sample_pc("OUTPUT", "port-binary-out")],
        "dependencies": [
            {
                "target_id": "LAB-07",
                "kind": "H",
                "version_constraint": ">=1.0.0 <2.0.0",
                "pinned_digest": VALID_DIGEST_B,
            }
        ],
        "capabilities": [
            {
                "capability_id": "cap-compile-ir",
                "status": "VERIFIED",
                "evidence_ref": "evc-0001",
            }
        ],
        "permissions": [
            {
                "action": "artifact.write",
                "resource_scope": "lab:LAB-06/artifacts/*",
                "justification": "Registrar artefato compilado no Artifact Store",
            }
        ],
        "execution_model": "PROCESS_SANDBOX",
        "resource_limits": {
            "cpu_millicores": 1000,
            "memory_mib": 512,
            "disk_mib": 256,
            "max_processes": 16,
            "network_egress_kib": 0,
        },
        "health_contract": {
            "probe_type": "IPC_PING",
            "interval_ms": 1000,
            "timeout_ms": 200,
        },
        "test_profile": "suite-compiler-conformance-v1",
        "evidence_refs": ["evc-0001"] if evidence_refs is None else evidence_refs,
        "compatibility": [
            {
                "target_component_id": "usf-comp-vm-001",
                "contract_version_range": "^1.0.0",
                "status": "DECLARED",
            }
        ],
        "lifecycle_state": "VERIFIED" if epistemic_claim == "VERIFIED" else "IMPLEMENTED",
    }


def _sample_ec() -> dict[str, Any]:
    return {
        "contract_kind": "usf.contract.ec.v1",
        "contract_version": "1.0.0",
        "execution_id": "exec-0001",
        "artifact_id": "art-compiler-001",
        "artifact_digest": VALID_DIGEST_A,
        "policy_decision_ref": "poldec-0001",
        "runtime": "NATIVE_SANDBOX",
        "target_architecture": "x86_64",
        "sandbox_adapter_profile": {
            "plane": "P1",
            "adapter_id": "p1-landlock-seccomp-v1",
            "isolation_level": "SECCOMP_LANDLOCK",
        },
        "inputs": [{"name": "main.src", "digest": VALID_DIGEST_B}],
        "expected_outputs": [
            {"name": "out.bin", "media_type": "application/octet-stream", "required": True}
        ],
        "permissions": ["fs.read.input", "fs.write.ephemeral"],
        "resource_budget": {
            "cpu_millicores": 500,
            "memory_mib": 256,
            "disk_mib": 128,
            "max_processes": 8,
            "network_egress_kib": 0,
        },
        "timeout_ms": 15000,
        "termination_policy": {
            "on_timeout": "KILL_FAIL_CLOSED",
            "on_budget_exceeded": "KILL_FAIL_CLOSED",
            "emit_evc_on_termination": True,
            "grace_period_ms": 250,
        },
        "network_policy": {
            "mode": "NONE",
            "allowed_endpoints": [],
        },
        "filesystem_policy": {
            "root_readonly": True,
            "allowed_mounts": [{"mount_path": "/work", "access": "RW_EPHEMERAL"}],
        },
        "persistence_policy": "ARTIFACT_STORE_ON_SUCCESS",
        "observability_policy": {
            "capture_stdout": True,
            "capture_stderr": True,
            "capture_resource_metrics": True,
        },
    }


def _sample_ac() -> dict[str, Any]:
    return {
        "contract_kind": "usf.contract.ac.v1",
        "contract_version": "1.0.0",
        "artifact_id": "art-compiler-001",
        "artifact_type": "BINARY",
        "content_digest": VALID_DIGEST_A,
        "canonicalization_rule": "RAW_BYTES_SHA256",
        "origin": {
            "component_id": "usf-comp-compiler-001",
            "component_version": "1.0.0",
            "source_digest": VALID_DIGEST_B,
        },
        "dependencies": [{"artifact_id": "art-stdlib-001", "content_digest": VALID_DIGEST_C}],
        "build_process": {
            "build_id": "build-0001",
            "builder_principal": "usf://build/SERVICE/build-orchestrator-01",
            "reproducibility_declared": "BOUNDED_ENVIRONMENT",
        },
        "build_environment": {
            "os": "linux",
            "arch": "x86_64",
            "toolchain_id": "rustc",
            "toolchain_version": "1.100.1",
        },
        "verification_state": "VERIFIED",
        "retention_policy": {
            "retention_days": 365,
            "immutable_until_revoked": True,
        },
    }


def _sample_evc(result: str = "PASS", termination_reason: str = "NONE") -> dict[str, Any]:
    return {
        "contract_kind": "usf.contract.evc.v1",
        "contract_version": "1.0.0",
        "evidence_id": "evc-0001",
        "subject_ref": "art-compiler-001",
        "subject_digest": VALID_DIGEST_A,
        "execution_id": "exec-0001",
        "claim": "Execução dentro do orçamento e timeout do EC sob P1 SandboxAdapter",
        "method": "EXECUTION_BROKER_OBSERVATION",
        "environment": {
            "os": "linux",
            "arch": "x86_64",
            "sandbox_plane": "P1",
            "runtime_version": "sandbox-adapter-1.0.0",
        },
        "executor_identity": "usf://execution/WORKER/broker-worker-01",
        "independent_verifier": "usf://verification/VERIFIER/verifier-01",
        "inputs_digest": VALID_DIGEST_B,
        "outputs_digest": VALID_DIGEST_C,
        "timestamp": "2026-12-27T15:00:00Z",
        "result": result,
        "termination_reason": termination_reason,
        "limitations": ["Validação restrita ao perfil Linux x86_64 em P1"],
    }


def _sample_policy_decision(effect: str = "ALLOW") -> dict[str, Any]:
    return {
        "contract_kind": "usf.contract.policy-decision.v1",
        "contract_version": "1.0.0",
        "decision_id": "poldec-0001",
        "policy_id": "policy-lab-exec-v1",
        "policy_version": "1.0.0",
        "policy_digest": VALID_DIGEST_A,
        "policy_engine_principal": "usf://governance/POLICY_ENGINE/core-pdp-01",
        "subject_principal": "usf://execution/COMPONENT/usf-comp-compiler-001",
        "action": "execution.start",
        "resource_ref": "lab:LAB-06/exec/exec-0001",
        "effect": effect,
        "fail_closed_enforced": True,
        "reason_codes": ["EXPLICIT_POLICY_MATCH"],
        "obligations": ["ENFORCE_P1_SANDBOX"],
        "evaluated_at": "2026-12-27T15:00:00Z",
        "expires_at": "2026-12-27T15:05:00Z",
    }


def _sample_lifecycle_transition(
    transition_kind: str = "STATE_PROMOTION",
    to_state: str = "VERIFIED",
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "contract_kind": "usf.contract.lifecycle-transition.v1",
        "contract_version": "1.0.0",
        "transition_id": "lct-0001",
        "transition_kind": transition_kind,
        "subject_id": "usf-comp-compiler-001",
        "component_version": "1.0.0",
        "from_state": "VERIFICATION_PENDING",
        "to_state": to_state,
        "actor_principal": "usf://verification/VERIFIER/verifier-01",
        "policy_decision_ref": "poldec-0001",
        "evidence_refs": ["evc-0001"],
        "reason": "Evidências obrigatórias verificadas sob escopo declarado",
        "timestamp": "2026-12-27T15:01:00Z",
    }
    if transition_kind == "COMPONENT_SUBSTITUTION":
        payload["substitution_compatibility"] = {
            "replaced_component_id": "usf-comp-compiler-000",
            "replaced_contract_version": "1.0.0",
            "replacement_contract_version": "1.1.0",
            "port_contracts_compatible": True,
            "compatible": True,
        }
    return payload


def _sample_event(sequence_no: int = 1, previous_event_digest: str | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "event_schema_version": "usf.event.v1",
        "event_id": f"evt-{sequence_no:04d}",
        "stream_id": "stream-lab-06-main",
        "sequence_no": sequence_no,
        "event_type": "EXECUTION_TERMINATED",
        "actor_id": "usf://execution/SERVICE/execution-broker-01",
        "subject_ref": "exec-0001",
        "operation_id": f"op-{sequence_no:04d}",
        "timestamp": "2026-12-27T15:02:00Z",
        "correlation_id": "corr-0001",
        "payload_digest": VALID_DIGEST_A,
    }
    if previous_event_digest is not None:
        payload["previous_event_digest"] = previous_event_digest
    return payload


def _sample_lab_manifest() -> dict[str, Any]:
    return {
        "manifest_kind": "usf.lab.manifest.v1",
        "contract_version": "1.0.0",
        "lab_id": "LAB-06",
        "display_name": "Compiler",
        "lab_class": "TOOLCHAIN",
        "default_sandbox_plane": "P1",
        "execution_profile_ref": "profile-lab-06-exec-v1",
        "baseline_host_dependencies": [
            {
                "capability": "host-bootstrap-toolchain",
                "host_plane": "P0",
                "bridge_plane": "P1",
            }
        ],
        "hard_dependencies": ["LAB-07"],
        "soft_integrations": ["LAB-03", "LAB-14"],
        "interoperability_integrations": ["LAB-20"],
        "bootstrap_profile": {
            "profile_id": "bootstrap-lab-06-v1",
            "allows_seed_toolchain": True,
        },
        "components": [
            {
                "component_id": "usf-comp-compiler-001",
                "ucc_schema_uri": "urn:usf:schema:usf.contract.ucc.v1",
                "ucc_digest": VALID_DIGEST_A,
            }
        ],
    }


def _verify_event_stream_monotonicity(events: list[dict[str, Any]]) -> None:
    """Validador de referência fail-closed para ordem estrita de sequence_no (Cenário 14)."""
    validator = _validator_for("urn:usf:schema:usf.event.v1")
    last_seq_by_stream: dict[str, int] = {}
    for event in events:
        validator.validate(event)
        stream_id = event["stream_id"]
        seq = event["sequence_no"]
        expected = last_seq_by_stream.get(stream_id, 0) + 1
        if seq != expected:
            raise ValueError(
                f"Violação fail-closed de sequence_no no stream {stream_id}: "
                f"recebido {seq}, esperado {expected}"
            )
        last_seq_by_stream[stream_id] = seq


def test_registry_and_all_9_schemas_are_valid_draft_2020_12() -> None:
    registry_meta, schemas_by_urn, _ = _load_offline_registry()
    assert registry_meta["network_fetch_allowed"] is False
    assert registry_meta["contract_schema_count"] == 9
    assert EXPECTED_CONTRACT_URNS.issubset(schemas_by_urn.keys())
    assert "urn:usf:schema:usf.common.v1" in schemas_by_urn

    for urn, schema_doc in schemas_by_urn.items():
        assert urn.startswith("urn:usf:schema:")
        assert schema_doc["$schema"] == "https://json-schema.org/draft/2020-12/schema"
        Draft202012Validator.check_schema(schema_doc)


def test_all_object_schemas_enforce_additional_properties_false() -> None:
    _, schemas_by_urn, _ = _load_offline_registry()
    for urn, schema_doc in schemas_by_urn.items():
        object_nodes = _iter_object_schemas(schema_doc)
        assert object_nodes, f"{urn} deve possuir ao menos um nó de objeto"
        for node_path, node in object_nodes:
            assert node.get("additionalProperties") is False, (
                f"Schema {urn} em {node_path} precisa definir additionalProperties: false"
            )


def test_offline_registry_blocks_external_ref_resolution() -> None:
    _, _, registry = _load_offline_registry()
    bad_schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": "https://example.invalid/external.schema.json",
    }
    validator = Draft202012Validator(bad_schema, registry=registry)
    with pytest.raises(Exception, match="Unresolvable") as exc_info:
        validator.validate({})
    cur: BaseException | None = exc_info.value
    causes: list[BaseException] = []
    while cur is not None:
        causes.append(cur)
        cur = cur.__cause__
    assert any(isinstance(err, RuntimeError) and "fail-closed" in str(err) for err in causes)


@pytest.mark.parametrize(
    ("urn", "payload"),
    [
        ("urn:usf:schema:usf.contract.ucc.v1", _sample_ucc()),
        ("urn:usf:schema:usf.contract.pc.v1", _sample_pc()),
        ("urn:usf:schema:usf.contract.ec.v1", _sample_ec()),
        ("urn:usf:schema:usf.contract.ac.v1", _sample_ac()),
        ("urn:usf:schema:usf.contract.evc.v1", _sample_evc()),
        ("urn:usf:schema:usf.contract.policy-decision.v1", _sample_policy_decision()),
        ("urn:usf:schema:usf.contract.lifecycle-transition.v1", _sample_lifecycle_transition()),
        ("urn:usf:schema:usf.event.v1", _sample_event(1)),
        ("urn:usf:schema:usf.lab.manifest.v1", _sample_lab_manifest()),
    ],
)
def test_all_9_contracts_accept_valid_payloads_and_reject_extra_properties(
    urn: str, payload: dict[str, Any]
) -> None:
    validator = _validator_for(urn)
    validator.validate(payload)

    mutated = copy.deepcopy(payload)
    mutated["unexpected_extra_field"] = "forbidden"
    with pytest.raises(ValidationError):
        validator.validate(mutated)


def test_usf_i02_ucc_verified_requires_non_empty_evidence_refs() -> None:
    validator = _validator_for("urn:usf:schema:usf.contract.ucc.v1")

    # DECLARED com evidence_refs vazio é aceito
    validator.validate(_sample_ucc(epistemic_claim="DECLARED", evidence_refs=[]))

    # VERIFIED com evidence_refs não vazio é aceito
    validator.validate(_sample_ucc(epistemic_claim="VERIFIED", evidence_refs=["evc-0001"]))

    # VERIFIED com evidence_refs vazio DEVE ser rejeitado (USF-I02)
    with pytest.raises(ValidationError):
        validator.validate(_sample_ucc(epistemic_claim="VERIFIED", evidence_refs=[]))

    # VERIFIED com evidence_refs ausente DEVE ser rejeitado (USF-I02)
    without_refs = _sample_ucc(epistemic_claim="VERIFIED", evidence_refs=["evc-0001"])
    del without_refs["evidence_refs"]
    with pytest.raises(ValidationError):
        validator.validate(without_refs)

    # Capacidade VERIFIED sem evidence_ref DEVE ser rejeitada
    bad_cap = _sample_ucc(epistemic_claim="DECLARED", evidence_refs=[])
    bad_cap["capabilities"] = [{"capability_id": "cap-compile-ir", "status": "VERIFIED"}]
    with pytest.raises(ValidationError):
        validator.validate(bad_cap)


def test_scenario_13_ec_timeout_budget_fail_closed_and_evc_fail() -> None:
    ec_validator = _validator_for("urn:usf:schema:usf.contract.ec.v1")
    evc_validator = _validator_for("urn:usf:schema:usf.contract.evc.v1")

    # EC rejeita timeout_ms <= 0, plano != P1 ou política diferente de KILL_FAIL_CLOSED
    bad_timeout = _sample_ec()
    bad_timeout["timeout_ms"] = 0
    with pytest.raises(ValidationError):
        ec_validator.validate(bad_timeout)

    bad_plane = _sample_ec()
    bad_plane["sandbox_adapter_profile"]["plane"] = "P0"
    with pytest.raises(ValidationError):
        ec_validator.validate(bad_plane)

    bad_term = _sample_ec()
    bad_term["termination_policy"]["on_budget_exceeded"] = "WARN_AND_CONTINUE"
    with pytest.raises(ValidationError):
        ec_validator.validate(bad_term)

    # EVC aceita FAIL sob TIMEOUT_EXCEEDED e RESOURCE_BUDGET_EXCEEDED
    evc_validator.validate(_sample_evc(result="FAIL", termination_reason="TIMEOUT_EXCEEDED"))
    evc_validator.validate(
        _sample_evc(result="FAIL", termination_reason="RESOURCE_BUDGET_EXCEEDED")
    )

    # EVC rejeita PASS quando houve violação de timeout_ms ou resource_budget
    with pytest.raises(ValidationError):
        evc_validator.validate(_sample_evc(result="PASS", termination_reason="TIMEOUT_EXCEEDED"))
    with pytest.raises(ValidationError):
        evc_validator.validate(
            _sample_evc(result="PASS", termination_reason="RESOURCE_BUDGET_EXCEEDED")
        )


def test_scenario_14_usf_i16_incompatible_substitution_and_event_sequence_replay() -> None:
    lc_validator = _validator_for("urn:usf:schema:usf.contract.lifecycle-transition.v1")
    ev_validator = _validator_for("urn:usf:schema:usf.event.v1")

    # Substituição compatível é aceita
    lc_validator.validate(_sample_lifecycle_transition("COMPONENT_SUBSTITUTION", "IMPLEMENTED"))

    # Substituição incompatível (USF-I16) é rejeitada fail-closed
    incompat = _sample_lifecycle_transition("COMPONENT_SUBSTITUTION", "IMPLEMENTED")
    incompat["substitution_compatibility"]["compatible"] = False
    with pytest.raises(ValidationError):
        lc_validator.validate(incompat)

    incompat_ports = _sample_lifecycle_transition("COMPONENT_SUBSTITUTION", "IMPLEMENTED")
    incompat_ports["substitution_compatibility"]["port_contracts_compatible"] = False
    with pytest.raises(ValidationError):
        lc_validator.validate(incompat_ports)

    # Promoção para VERIFIED sem evidence_refs é rejeitada
    no_ev = _sample_lifecycle_transition("STATE_PROMOTION", "VERIFIED")
    no_ev["evidence_refs"] = []
    with pytest.raises(ValidationError):
        lc_validator.validate(no_ev)

    # Event sequence_no <= 0 ou sequence_no >= 2 sem previous_event_digest é rejeitado
    with pytest.raises(ValidationError):
        ev_validator.validate(_sample_event(0))
    with pytest.raises(ValidationError):
        ev_validator.validate(_sample_event(2, previous_event_digest=None))

    # Stream monotônico válido passa
    _verify_event_stream_monotonicity(
        [_sample_event(1), _sample_event(2, previous_event_digest=VALID_DIGEST_B)]
    )

    # Replay de sequence_no (1 -> 1) rejeitado fail-closed
    with pytest.raises(ValueError, match="sequence_no"):
        _verify_event_stream_monotonicity([_sample_event(1), _sample_event(1)])

    # Fora de ordem (1 -> 3) rejeitado fail-closed
    with pytest.raises(ValueError, match="sequence_no"):
        _verify_event_stream_monotonicity(
            [_sample_event(1), _sample_event(3, previous_event_digest=VALID_DIGEST_B)]
        )


def test_negative_digests_principals_and_lab_manifest_constraints() -> None:
    ac_validator = _validator_for("urn:usf:schema:usf.contract.ac.v1")
    pd_validator = _validator_for("urn:usf:schema:usf.contract.policy-decision.v1")
    lab_validator = _validator_for("urn:usf:schema:usf.lab.manifest.v1")

    # Digest nulo proibido
    bad_ac = _sample_ac()
    bad_ac["content_digest"] = NULL_DIGEST
    with pytest.raises(ValidationError):
        ac_validator.validate(bad_ac)

    # PolicyDecision não pode vir de UI/HUMAN nem desligar fail_closed_enforced
    bad_pd = _sample_policy_decision("ALLOW")
    bad_pd["policy_engine_principal"] = "usf://ui/HUMAN/operator-1"
    with pytest.raises(ValidationError):
        pd_validator.validate(bad_pd)

    bad_pd_fc = _sample_policy_decision("ALLOW")
    bad_pd_fc["fail_closed_enforced"] = False
    with pytest.raises(ValidationError):
        pd_validator.validate(bad_pd_fc)

    # LabManifest exige LAB-01..LAB-25, coluna B não vazia e plano P1
    bad_lab_id = _sample_lab_manifest()
    bad_lab_id["lab_id"] = "LAB-26"
    with pytest.raises(ValidationError):
        lab_validator.validate(bad_lab_id)

    bad_lab_b = _sample_lab_manifest()
    bad_lab_b["baseline_host_dependencies"] = []
    with pytest.raises(ValidationError):
        lab_validator.validate(bad_lab_b)


def test_frozen_spec_documents_close_architecture_and_contract_gaps() -> None:
    arch = ARCH_SPEC_PATH.read_text(encoding="utf-8")
    contracts = CONTRACTS_SPEC_PATH.read_text(encoding="utf-8")

    # Fronteira de não-duplicação com ARKHE-MODEL-FOUNDRY-001
    assert "ARKHE-MODEL-FOUNDRY-001" in arch
    assert "ARKHE-MODEL-FOUNDRY-001" in contracts

    # Lacuna 5: P1 (HostBridge & SandboxAdapter) e coluna B para os 25 laboratórios
    assert "HostBridge & SandboxAdapter" in arch
    assert "Coluna `B`" in arch
    for idx in range(1, 26):
        assert f"`LAB-{idx:02d}`" in arch

    # Lacunas 1-4: 9 schemas, USF-I02, URN, 14/14 cenários e AC-01..AC-16
    for urn in EXPECTED_CONTRACT_URNS:
        assert urn in contracts
    assert "USF-I02" in contracts
    assert "referencing.Registry" in contracts
    for idx in range(1, 15):
        assert f"Cenário {idx:02d}" in contracts
    for idx in range(1, 17):
        assert f"`AC-{idx:02d}`" in arch
        assert f"`AC-{idx:02d}`" in contracts
