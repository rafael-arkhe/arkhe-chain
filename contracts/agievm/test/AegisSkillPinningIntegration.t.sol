// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

/// @notice Mock que reverte em `verifySkill` para validar o comportamento fail-closed do `ActionGate`.
contract RevertingPolicyRegistry {
    function verifySkill(bytes32, bytes32) external pure returns (bool, bytes32) {
        revert("POLICY_REGISTRY_UNAVAILABLE");
    }
}

/// @title AegisSkillPinningIntegrationTest
/// @notice Testes de integração do pin de skills consolidado em `AegisPolicyRegistry`
///         (timelock de 48h para revogação emergencial) com o `ActionGate` fail-closed.
contract AegisSkillPinningIntegrationTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID = keccak256("policy-aegis-skill-pin");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-juno-skill-001");
    bytes private constant PROMPT = bytes("executar skill pinado via AegisPolicyRegistry");
    bytes private constant DEFAULT_REPLY = bytes("skill-executado-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-juno-deterministica");

    string private constant DAPP_NAME = "juno.swap.v1";
    bytes32 private constant SKILL_ID = keccak256(bytes(DAPP_NAME));

    bytes32 private skillHashV1;
    bytes32 private wrongSkillHash;
    bytes32 private emergencyReasonHash;

    address private governance = address(0x1111);
    address private relayer = address(0x2222);
    address private signer;

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    AegisPolicyRegistry private policyRegistry;
    ActionGate private gate;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);
        skillHashV1 =
            sha256("ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi/skill-v1.md");
        wrongSkillHash = sha256("ipfs://tampered-malicious-skill.md");
        emergencyReasonHash = keccak256("CVE-2026-JUNO-SKILL-COMPROMISED");

        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-juno", DEFAULT_REPLY, keccak256("salt-juno"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.setGovernance(governance);
        vm.prank(governance);
        policyRegistry.setRelayer(relayer);

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setGovernance(governance);
        vm.prank(governance);
        gate.setPolicyRegistry(policyRegistry);
    }

    function _buildSignedTypedRequest(
        ActionGate targetGate,
        uint256 nonce,
        ActionGate.ActionType actionType,
        string memory dappName,
        bytes32 skillHash
    ) internal view returns (ActionGate.TypedActionRequest memory req) {
        bytes32 digest = targetGate.computeTypedMessageHash(
            PROPOSAL_HASH, MODEL_ID, nonce, PROMPT, actionType, dappName, skillHash
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req = ActionGate.TypedActionRequest({
            proposalHash: PROPOSAL_HASH,
            modelId: MODEL_ID,
            nonce: nonce,
            prompt: PROMPT,
            signature: abi.encodePacked(r, s, v),
            pubkey: abi.encodePacked(signer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            actionType: actionType,
            dappName: dappName,
            skillHash: skillHash
        });
    }

    function test_only_governance_can_set_policy_registry_on_action_gate() public {
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setPolicyRegistry(policyRegistry);
    }

    function test_typed_skill_action_succeeds_when_pinned_and_blocks_on_mismatch() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        ActionGate.TypedActionRequest memory okReq = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        ActionGate.TypedGateResult memory okRes = gate.executeTypedAction(okReq);
        assertTrue(okRes.approved);
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);

        // Hash adulterado deve falhar fechado sem chamar chat() nem mutar nonce.
        ActionGate.TypedActionRequest memory badReq = _buildSignedTypedRequest(
            gate, 2, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, wrongSkillHash
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.TypedGateResult memory badRes = gate.executeTypedAction(badReq);
        assertFalse(badRes.approved);
        assertEq(badRes.reasonCode, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
    }

    function test_emergency_revoke_48h_timelock_enforced_in_action_gate() public {
        vm.prank(governance);
        policyRegistry.pinSkill(SKILL_ID, skillHashV1);

        vm.prank(relayer);
        policyRegistry.emergencyRevokeSkill(SKILL_ID, emergencyReasonHash);

        // Antes das 48h, skill ainda está válido.
        vm.warp(block.timestamp + 47 hours);
        ActionGate.TypedActionRequest memory beforeReq = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        ActionGate.TypedGateResult memory beforeRes = gate.executeTypedAction(beforeReq);
        assertTrue(beforeRes.approved);

        // Após 48h, revogação entra em vigor e bloqueia fail-closed.
        vm.warp(block.timestamp + 2 hours);
        ActionGate.TypedActionRequest memory afterReq = _buildSignedTypedRequest(
            gate, 2, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.TypedGateResult memory afterRes = gate.executeTypedAction(afterReq);
        assertFalse(afterRes.approved);
        assertEq(afterRes.reasonCode, ReasonCodes.REJECTED_REVOKED_SKILL);
    }

    function test_reverting_policy_registry_fails_closed() public {
        RevertingPolicyRegistry brokenRegistry = new RevertingPolicyRegistry();
        vm.prank(governance);
        gate.setPolicyRegistry(AegisPolicyRegistry(address(brokenRegistry)));

        ActionGate.TypedActionRequest memory req = _buildSignedTypedRequest(
            gate, 1, ActionGate.ActionType.TOOL_CALL, DAPP_NAME, skillHashV1
        );
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.TypedGateResult memory res = gate.executeTypedAction(req);
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNPINNED_SKILL);
    }
}
