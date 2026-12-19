// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title SafetyPlaneRealtimeRuleShiftTest
/// @notice Verifica a transição two-phase (`stagePolicyEpoch` + `activatePolicyEpoch`) em tempo real
///         garantindo atomicidade da troca de `activeEpochId` e preservação integral de vetos e `HOLD` pendentes.
contract SafetyPlaneRealtimeRuleShiftTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant WARDEN1_PK = 0x1111;
    uint256 private constant WARDEN2_PK = 0x2222;
    uint256 private constant WARDEN3_PK = 0x3333;
    address private constant GUARDIAN_ALPHA = address(0x60A2D1A1);
    address private constant UNAUTHORIZED_CALLER = address(0xBAD001);

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID_V1 = keccak256("policy-realtime-v1");
    bytes32 private constant POLICY_ID_V2 = keccak256("policy-realtime-v2");
    bytes32 private constant SCOPE_V1 = keccak256("scope-realtime-v1");
    bytes32 private constant SCOPE_V2 = keccak256("scope-realtime-v2");
    bytes32 private constant MODEL_ID = keccak256("model-realtime-main");
    bytes32 private constant MODEL_ID_PAUSED = keccak256("model-realtime-paused");
    bytes32 private constant PROPOSAL_HELD = keccak256("proposal-held-across-shift");
    bytes32 private constant PROPOSAL_VETOED = keccak256("proposal-vetoed-across-shift");
    bytes32 private constant PROPOSAL_UNREGISTERED = keccak256("proposal-unregistered-v2");
    bytes32 private constant PROPOSAL_CLEAN_V2 = keccak256("proposal-registered-v2");
    bytes private constant PROMPT = bytes("inferencia sob transicao atomica de politica");
    bytes private constant DEFAULT_REPLY = bytes("resposta-realtime-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-realtime-shift");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private signer;
    address private warden1;
    address private warden2;
    address private warden3;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);
        warden1 = vm.addr(WARDEN1_PK);
        warden2 = vm.addr(WARDEN2_PK);
        warden3 = vm.addr(WARDEN3_PK);

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID_V1,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_V1,
            uint64(block.timestamp + 86400),
            keccak256("policy-doc-v1")
        );
        policyRegistry.registerPolicy(
            POLICY_ID_V2,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            SCOPE_V2,
            uint64(block.timestamp + 86400),
            keccak256("policy-doc-v2")
        );
        policyRegistry.registerClaim(
            PROPOSAL_CLEAN_V2,
            AegisPolicyRegistry.ClaimKind.PREDICTION,
            POLICY_ID_V2,
            1,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("claim-clean-v2")
        );

        verifier = new ECDSAVerifier();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN_ALPHA);
        safetyPlane.configureWardenTriumvirate(warden1, warden2, warden3);
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setModelAllowed(MODEL_ID_PAUSED, true);

        uint256 epoch1 = safetyPlane.stagePolicyEpoch(POLICY_ID_V1, 1, false, false);
        safetyPlane.activatePolicyEpoch(epoch1);

        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-realtime", DEFAULT_REPLY, keccak256("salt-rt"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(MODEL_ID_PAUSED, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID_V1);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce) internal view returns (bytes memory) {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signVeto(uint256 wardenPk, bytes32 proposalHash, bytes32 reasonCode)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = safetyPlane.computeSignedVetoDigest(proposalHash, reasonCode);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(wardenPk, digest);
        return abi.encodePacked(r, s, v);
    }

    function testVetoHoldsAtomicallyAcrossRealtimeRuleUpdate() public {
        // 1. Registra HOLD, SAFETY_VETO irreversível e pausa de modelo antes da transição de regras.
        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.placeProposalHold(PROPOSAL_HELD, ReasonCodes.SAFETY_HOLD);

        bytes memory vetoSig = _signVeto(WARDEN1_PK, PROPOSAL_VETOED, ReasonCodes.SAFETY_VETO);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_VETOED,
            ReasonCodes.SAFETY_VETO,
            vetoSig,
            abi.encodePacked(warden1),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        vm.prank(GUARDIAN_ALPHA);
        safetyPlane.pauseModel(MODEL_ID_PAUSED);

        // 2. Fase 1 (stage): grava candidato v2 sem alterar o epoch ativo (sem leitura intermediária inconsistente).
        uint256 epoch2 = safetyPlane.stagePolicyEpoch(POLICY_ID_V2, 1, true, true);
        assertEq(epoch2, 2);
        assertEq(safetyPlane.activeEpochId(), 1);
        assertEq(safetyPlane.activePolicyId(), POLICY_ID_V1);
        assertEq(safetyPlane.activePolicyVersion(), 1);
        assertFalse(safetyPlane.requireRegisteredClaim());
        assertFalse(safetyPlane.requireActionScope());

        // Proposta sem claim registrada e sem actionScope continua permitida sob epoch 1 enquanto epoch 2 está apenas staged.
        (bool allowedBeforeShift, bytes32 reasonBeforeShift) =
            safetyPlane.isActionAllowed(PROPOSAL_UNREGISTERED, MODEL_ID);
        assertTrue(allowedBeforeShift);
        assertEq(reasonBeforeShift, ReasonCodes.APPROVED);

        // 3. Fase 2 (activate): promove activeEpochId em uma única escrita de storage.
        vm.record();
        safetyPlane.activatePolicyEpoch(epoch2);
        (, bytes32[] memory writes) = vm.accesses(address(safetyPlane));
        assertEq(writes.length, 1, "activatePolicyEpoch deve promover activeEpochId em uma unica escrita de storage");

        // 4. Todas as regras do novo bundle tornam-se ativas atomicamente.
        assertEq(safetyPlane.activeEpochId(), epoch2);
        assertEq(safetyPlane.activePolicyId(), POLICY_ID_V2);
        assertEq(safetyPlane.activePolicyVersion(), 1);
        assertTrue(safetyPlane.requireRegisteredClaim());
        assertTrue(safetyPlane.requireActionScope());

        ISafetyPlane.AtomicPolicyEpoch memory activeEpoch = safetyPlane.getActivePolicyEpoch();
        assertEq(activeEpoch.policyId, POLICY_ID_V2);
        assertEq(activeEpoch.policyVersion, 1);
        assertTrue(activeEpoch.requireRegisteredClaim);
        assertTrue(activeEpoch.requireActionScope);
        assertTrue(activeEpoch.exists);

        // 5. Vetos e HOLDs pendentes permanecem bloqueados após a troca de regras (sem invocar chat()).
        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_HELD)), uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );
        assertTrue(safetyPlane.hasPermanentSafetyVeto(PROPOSAL_VETOED));
        assertEq(
            uint256(safetyPlane.getProposalHoldState(PROPOSAL_VETOED)),
            uint256(IGuardianHierarchy.ProposalHoldState.ESCALATED_VETO)
        );
        assertTrue(safetyPlane.pausedModel(MODEL_ID_PAUSED));

        (bool heldAllowed, bytes32 heldReason) = safetyPlane.isActionAllowed(PROPOSAL_HELD, MODEL_ID, SCOPE_V2);
        assertFalse(heldAllowed);
        assertEq(heldReason, ReasonCodes.SAFETY_HOLD);

        (bool vetoAllowed, bytes32 vetoReason) = safetyPlane.isActionAllowed(PROPOSAL_VETOED, MODEL_ID, SCOPE_V2);
        assertFalse(vetoAllowed);
        assertEq(vetoReason, ReasonCodes.SAFETY_VETO);

        (bool pausedAllowed, bytes32 pausedReason) =
            safetyPlane.isActionAllowed(PROPOSAL_CLEAN_V2, MODEL_ID_PAUSED, SCOPE_V2);
        assertFalse(pausedAllowed);
        assertEq(pausedReason, ReasonCodes.REJECTED_SAFETY_PLANE);

        // Execução via ActionGate também falha fechado para proposta em HOLD e proposta com SAFETY_VETO.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory heldGateRes = gate.executeAction(
            PROPOSAL_HELD,
            MODEL_ID,
            1,
            PROMPT,
            _signAction(PROPOSAL_HELD, MODEL_ID, 1),
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(heldGateRes.approved);
        assertEq(heldGateRes.reasonCode, ReasonCodes.SAFETY_HOLD);

        ActionGate.GateResult memory vetoGateRes = gate.executeAction(
            PROPOSAL_VETOED,
            MODEL_ID,
            2,
            PROMPT,
            _signAction(PROPOSAL_VETOED, MODEL_ID, 2),
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(vetoGateRes.approved);
        assertEq(vetoGateRes.reasonCode, ReasonCodes.SAFETY_VETO);

        // 6. Novas regras do epoch 2 entram em vigor atomicamente para propostas limpas.
        (bool noScopeAllowed, bytes32 noScopeReason) = safetyPlane.isActionAllowed(PROPOSAL_CLEAN_V2, MODEL_ID);
        assertFalse(noScopeAllowed);
        assertEq(noScopeReason, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        (bool unregAllowed, bytes32 unregReason) =
            safetyPlane.isActionAllowed(PROPOSAL_UNREGISTERED, MODEL_ID, SCOPE_V2);
        assertFalse(unregAllowed);
        assertEq(unregReason, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);

        (bool cleanAllowed, bytes32 cleanReason) = safetyPlane.isActionAllowed(PROPOSAL_CLEAN_V2, MODEL_ID, SCOPE_V2);
        assertTrue(cleanAllowed);
        assertEq(cleanReason, ReasonCodes.APPROVED);
    }

    function testActivatePolicyEpochRevertsWhenPolicyRevokedOrInactive() public {
        uint256 epoch2 = safetyPlane.stagePolicyEpoch(POLICY_ID_V2, 1, true, true);
        policyRegistry.revokePolicyVersion(POLICY_ID_V2, 1, ReasonCodes.REJECTED_POLICY_REVOKED);

        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.PolicyNotActive.selector, ReasonCodes.REJECTED_POLICY_REVOKED)
        );
        safetyPlane.activatePolicyEpoch(epoch2);

        // Estado ativo permanece inalterado no epoch 1 após reversão.
        assertEq(safetyPlane.activeEpochId(), 1);
        assertEq(safetyPlane.activePolicyId(), POLICY_ID_V1);
        assertFalse(safetyPlane.requireRegisteredClaim());
        assertFalse(safetyPlane.requireActionScope());
    }

    function testActivatePolicyEpochRevertsWhenEpochNotStaged() public {
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.PolicyEpochNotFound.selector, 0));
        safetyPlane.activatePolicyEpoch(0);

        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.PolicyEpochNotFound.selector, 99));
        safetyPlane.activatePolicyEpoch(99);
    }

    function testOnlyAdminCanStageAndActivatePolicyEpoch() public {
        vm.prank(UNAUTHORIZED_CALLER);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.stagePolicyEpoch(POLICY_ID_V2, 1, false, false);

        uint256 epoch2 = safetyPlane.stagePolicyEpoch(POLICY_ID_V2, 1, false, false);

        vm.prank(UNAUTHORIZED_CALLER);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.activatePolicyEpoch(epoch2);
    }
}
