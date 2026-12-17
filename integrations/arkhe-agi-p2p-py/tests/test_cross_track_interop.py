"""Cross-track interoperability test: agi-n1 Stage-3 sealed Receipt -> arkhe-agi-p2p ML-DSA-65 InferenceBlock."""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

from arkhe_agi_p2p import (
    AFiRReceipt,
    InferenceBlock,
    load_and_audit_chain,
)

AGI_N1_ROOT = Path(__file__).resolve().parents[3] / "agi-n1"


def test_cross_track_agi_n1_receipt_anchored_in_mldsa65_p2p_chain(ecosystem, tmp_path: Path) -> None:
    if str(AGI_N1_ROOT) not in sys.path:
        sys.path.insert(0, str(AGI_N1_ROOT))

    from agi_n1 import (  # noqa: PLC0415
        ActionGate,
        ContextState,
        CopilotModel,
        GateStatus,
        MockBackend,
        MockSOPRetriever,
        ModelRegistry,
        Policy,
        SafetyPlane,
        generate_keypair,
    )
    from verify_proposal_receipt import verify_proposal_receipt  # noqa: PLC0415

    # 1. Produce an agi-n1 Stage-3 sealed & auditor-cosigned receipt (no execution authority)
    gate_kp = generate_keypair("ED25519")
    safety_kp = generate_keypair("ED25519")
    model_kp = generate_keypair("ED25519")
    auditor_kp = generate_keypair("ED25519")

    registry = ModelRegistry(admins={"alice"}, min_quorum=1)
    registry.register_model("n1-copilot", "3.0.0", model_kp.public_key_hex, "sha256:n1-v3", registered_by="alice")
    registry.promote("n1-copilot", "3.0.0", approvers=["alice"])

    policy = Policy(
        policy_id="n1-interop",
        policy_version="2026.12",
        approved_sources={"sop-atendimento-atraso": ["2026.1"]},
    )
    gate = ActionGate(
        gate_keypair=gate_kp,
        model_registry=registry,
        safety_plane=SafetyPlane(safety_kp),
        policies={(policy.policy_id, policy.policy_version): policy},
        auditor_keypair=auditor_kp,
    )
    copilot = CopilotModel("n1-copilot", "3.0.0", model_kp)
    ctx = ContextState(intent="DELIVERY_DELAY", context_facts=MockBackend().get_order("ORD-P2P-1"))
    ev = MockSOPRetriever().retrieve(ctx.intent)
    proposal = copilot.propose(ctx, ev, policy_id=policy.policy_id, policy_version=policy.policy_version)
    n1_receipt = gate.evaluate(proposal, ctx, ev)
    assert n1_receipt.action_gate_decision.status == GateStatus.APPROVED

    n1_pubkeys = {
        "gate": gate.public_key_hex,
        "gate_scheme": gate.signature_scheme,
        "safety_plane": safety_kp.public_key_hex,
        "safety_scheme": safety_kp.scheme,
        "auditor": auditor_kp.public_key_hex,
        "auditor_scheme": auditor_kp.scheme,
    }
    n1_vr = verify_proposal_receipt(n1_receipt, n1_pubkeys, registry.export_snapshot())
    assert n1_vr.valid, n1_vr.errors

    # 2. Wrap the externally verified agi-n1 digest inside an ML-DSA-65 AFiRReceipt & P2P block
    input_payload = json.dumps({"context_hash": n1_receipt.context_hash, "policy_id": policy.policy_id}, sort_keys=True)
    output_payload = json.dumps(
        {
            "agi_n1_receipt_hash": n1_receipt.receipt_hash,
            "gate_status": n1_receipt.action_gate_decision.status,
            "auditor_signed": n1_receipt.auditor_signature is not None,
        },
        sort_keys=True,
    )
    digest = ecosystem["store"].put_weights(ecosystem["model_bytes"])
    afir_receipt = AFiRReceipt.create_signed(
        keypair=ecosystem["provider_kp"],
        provider_id="Provider_Node_Alpha",
        input_data=input_payload,
        output_data=output_payload,
        model_sha256=digest.sha256,
        model_blake3=digest.blake3,
    )
    block1 = InferenceBlock.create_signed(
        proposer_keypair=ecosystem["validator_kp"],
        proposer_id="Validator_0",
        index=1,
        previous_block_hash=ecosystem["genesis_block"].block_hash,
        receipt=afir_receipt,
    )

    node = ecosystem["node"]
    add_res = node.validate_and_add_block(block1)
    assert add_res.ok is True, add_res.reason

    # 3. Persist chain & store, then audit full genesis replay + anti-rollback
    chain_file = tmp_path / "interop_chain.json"
    store_file = tmp_path / "interop_store.json"
    node.save_json(chain_file)
    ecosystem["store"].export_json(store_file)

    audit_report, _ = load_and_audit_chain(
        chain_file,
        store_file,
        ecosystem["registry"],
        ecosystem["validator_pubkeys"],
        expected_min_height=2,
        trusted_checkpoint_hash=block1.block_hash,
    )
    assert audit_report.ok is True, audit_report.reason
    assert audit_report.blocks_verified == 2

    # 4. Fail-closed tamper checks across both boundaries (no cross-layer bypass)
    tampered_n1 = copy.deepcopy(n1_receipt.to_dict())
    tampered_n1["context_hash"] = "f" * 64
    assert verify_proposal_receipt(tampered_n1, n1_pubkeys, registry.export_snapshot()).valid is False

    tampered_afir = copy.deepcopy(afir_receipt)
    tampered_afir.output_data = json.dumps({"agi_n1_receipt_hash": "0" * 64, "gate_status": "FORGED"})
    bad_block = InferenceBlock.create_signed(
        proposer_keypair=ecosystem["validator_kp"],
        proposer_id="Validator_0",
        index=2,
        previous_block_hash=block1.block_hash,
        receipt=tampered_afir,
    )
    assert node.validate_and_add_block(bad_block).ok is False
