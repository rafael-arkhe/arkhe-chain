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
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title AegisSafetyPlaneTest
/// @notice Testes de integração do `SafetyPlane` canônico com `AegisPolicyRegistry`
///         (hook opcional de alegação registrada, allowlist de modelo, rate limits e TTL de heartbeat único).
contract AegisSafetyPlaneTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    address private constant GUARDIAN = address(0x60A2D1A4);

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID = keccak256("policy-aegis-v1");
    bytes32 private constant POLICY_HASH_V1 = keccak256("aegis-policy-document-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-stage3-v1");
    bytes32 private constant MODEL_ID_DISALLOWED = keccak256("chatevm-stage3-unlisted");
    bytes32 private constant PROPOSAL_HASH = keccak256("claim-prediction-001");
    bytes32 private constant UNREGISTERED_PROPOSAL = keccak256("claim-unregistered-999");
    bytes private constant PROMPT = bytes("executar inferencia sob SafetyPlane canonico");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage3-aegis-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage3-aegis");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private signer;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-aegis-v1"),
            uint64(block.timestamp + 86400),
            POLICY_HASH_V1
        );
        policyRegistry.registerClaim(
            PROPOSAL_HASH,
            AegisPolicyRegistry.ClaimKind.PREDICTION,
            POLICY_ID,
            1,
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("claim-content-001")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setActivePolicy(POLICY_ID, 1);
        safetyPlane.setGuardian(GUARDIAN, true);
        safetyPlane.setWindowConfig(60, 3);
        safetyPlane.setModelWindowBudget(MODEL_ID, 2);
        safetyPlane.setRequireRegisteredClaim(true);

        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage3", DEFAULT_REPLY, keccak256("salt-s3"));
        mockModel.setFixedSeed(true, FIXED_SEED);

        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(MODEL_ID_DISALLOWED, address(mockModel));

        safetyPlane.setModelAllowed(MODEL_ID, true);

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _sign(bytes32 proposalHash, bytes32 modelId, uint256 nonce) internal view returns (bytes memory sig) {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function test_registered_claim_hook_blocks_unregistered_claim_before_chat() public {
        bytes memory sig = _sign(UNREGISTERED_PROPOSAL, MODEL_ID, 1);

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            UNREGISTERED_PROPOSAL,
            MODEL_ID,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);
    }

    function test_model_allowlist_blocks_disallowed_model_before_verifier() public {
        bytes memory sig = _sign(PROPOSAL_HASH, MODEL_ID_DISALLOWED, 1);

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_DISALLOWED,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
    }

    function test_rate_caps_enforce_and_reset_on_next_window() public {
        bytes memory pubkey = abi.encodePacked(signer);

        ActionGate.GateResult memory r1 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(r1.approved);

        ActionGate.GateResult memory r2 = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(r2.approved);

        // Ação 3 na mesma janela deve ser bloqueada por REJECTED_RATE_LIMIT.
        bytes memory sig3 = _sign(PROPOSAL_HASH, MODEL_ID, 3);
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        ActionGate.GateResult memory r3 =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 3, PROMPT, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assertFalse(r3.approved);
        assertEq(r3.reasonCode, ReasonCodes.REJECTED_RATE_LIMIT);

        // Avança para a próxima janela de 60s -> orçamento é restaurado.
        vm.warp(1_700_000_060);
        ActionGate.GateResult memory r4 =
            gate.executeAction(PROPOSAL_HASH, MODEL_ID, 3, PROMPT, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assertTrue(r4.approved);
    }

    function test_heartbeat_ttl_enforced_solely_by_safety_plane_fail_closed() public {
        safetyPlane.setHeartbeatConfig(true, 30);
        safetyPlane.setHeartbeatRelayer(GUARDIAN);
        vm.prank(GUARDIAN);
        safetyPlane.recordHeartbeat(1, uint64(block.timestamp), keccak256("hb-1"));

        bytes memory pubkey = abi.encodePacked(signer);
        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(okRes.approved);

        // Após expirar o TTL do heartbeat, SafetyPlane bloqueia antes de chat() e sem mutar nonce.
        vm.warp(block.timestamp + 31);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory staleRes = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID,
            2,
            PROMPT,
            _sign(PROPOSAL_HASH, MODEL_ID, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(staleRes.approved);
        assertEq(staleRes.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }
}
