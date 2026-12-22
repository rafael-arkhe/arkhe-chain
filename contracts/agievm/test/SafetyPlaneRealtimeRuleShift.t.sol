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
/// @notice Valida o swap atômico versionado `AtomicPolicyEpoch` no `SafetyPlane` sob troca de regra em tempo real
///         concorrente com `HOLD`, `SAFETY_VETO` assinado irreversível e avaliações do `ActionGate`.
contract SafetyPlaneRealtimeRuleShiftTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant WARDEN1_PK = 0x1111;
    uint256 private constant WARDEN2_PK = 0x2222;
    uint256 private constant WARDEN3_PK = 0x3333;
    address private constant GUARDIAN_ALPHA = address(0x60A2D1A1);
    address private constant GUARDIAN_BETA = address(0x60A2D1A2);

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-atomic-epoch-v1");
    bytes32 private constant POLICY_V1 = keccak256("policy-realtime-v1");
    bytes32 private constant POLICY_V2 = keccak256("policy-realtime-v2");
    bytes32 private constant POLICY_REVOKED = keccak256("policy-realtime-revoked");
    bytes32 private constant SCOPE_V1 = keccak256("scope:realtime:v1");
    bytes32 private constant SCOPE_V2 = keccak256("scope:realtime:v2");
    bytes32 private constant BUNDLE_HASH_V1 = keccak256("bundle:atomic-epoch:v1");
    bytes32 private constant BUNDLE_HASH_V2 = keccak256("bundle:atomic-epoch:v2");
    bytes32 private constant MODEL_ID = keccak256("chatevm-realtime-v1");

    bytes32 private constant PROPOSAL_HELD = keccak256("proposal-active-hold");
    bytes32 private constant PROPOSAL_VETOED = keccak256("proposal-active-safety-veto");
    bytes32 private constant PROPOSAL_UNREGISTERED = keccak256("proposal-unregistered-claim");
    bytes32 private constant PROPOSAL_V2_REGISTERED = keccak256("proposal-v2-registered-claim");

    bytes private constant PROMPT = bytes("avaliar troca atomica de politica no SafetyPlane");
    bytes private constant DEFAULT_REPLY = bytes("resposta-epoch-atomico-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-atomic-policy-epoch");

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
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
            POLICY_V1,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_V1,
            uint64(block.timestamp + 1 days),
            BUNDLE_HASH_V1
        );
        policyRegistry.registerPolicy(
            POLICY_V2,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            SCOPE_V2,
            uint64(block.timestamp + 1 days),
            BUNDLE_HASH_V2
        );
        uint256 revokedVer = policyRegistry.registerPolicy(
            POLICY_REVOKED,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_V2,
            uint64(block.timestamp + 1 days),
            keccak256("bundle:revoked")
        );
        policyRegistry.revokePolicyVersion(POLICY_REVOKED, revokedVer, ReasonCodes.REJECTED_POLICY_REVOKED);

        policyRegistry.registerClaim(
            PROPOSAL_V2_REGISTERED,
            AegisPolicyRegistry.ClaimKind.POLICY,
            POLICY_V2,
            1,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("claim-v2-registered")
        );

        verifier = new ECDSAVerifier();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN_ALPHA);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.BETA, GUARDIAN_BETA);
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(3600, 100);

        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_V1,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: BUNDLE_HASH_V1,
                activatedAt: 0
            })
        );

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-atomic", DEFAULT_REPLY, keccak256("salt-atomic"));
        mockModel.setFixedSeed(true, FIXED_SEED);
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_V1);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));
        safetyPlane.configureWardenTriumvirate(warden1, warden2, warden3);
    }

    function _signV1(bytes32 proposalHash, uint256 nonce) internal view returns (bytes memory sig) {
        bytes32 digest =
            gate.computeMessageHash(proposalHash, MODEL_ID, nonce, PROMPT, safetyPlane.currentPolicyEpoch().epochId);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _buildSignedV2(bytes32 proposalHash, uint256 nonce, bytes32 actionScope)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req)
    {
        req.proposalHash = proposalHash;
        req.modelId = MODEL_ID;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.actionScope = actionScope;
        req.policyEpoch = safetyPlane.currentPolicyEpoch().epochId;
        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);
    }

    function _signVeto(bytes32 proposalHash, bytes32 reasonCode) internal view returns (bytes memory sig) {
        bytes32 digest = safetyPlane.computeSignedVetoDigest(proposalHash, reasonCode);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(WARDEN1_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function _approveCommitPolicyEpoch(ISafetyPlane.AtomicPolicyEpoch memory nextEpoch) internal {
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_SET_ACTIVE_POLICY(), keccak256(abi.encode(nextEpoch)), safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);
    }

    function _approveStagePolicyEpoch(
        bytes32 policyId,
        uint256 policyVersion,
        bool requireRegisteredClaim_,
        bool requireActionScope_
    ) internal {
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_STAGE_POLICY_EPOCH(),
            keccak256(abi.encode(policyId, policyVersion, requireRegisteredClaim_, requireActionScope_)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);
    }

    function _approveActivatePolicyEpoch(uint256 epochId) internal {
        bytes32 actionHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_ACTIVATE_POLICY_EPOCH(), keccak256(abi.encode(epochId)), safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(actionHash);
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(actionHash);
    }

    /// @notice Valida troca de política atômica concorrente com `HOLD`/`SAFETY_VETO` ativo e `ActionGate`.
    /// @dev Garante ausência de estado parcial entre `policyId` e flags (`requireRegisteredClaim`/`requireActionScope`),
    ///      preservação integral de vetos/holds entre épocas e remoção dos setters parciais mutáveis.
    function testVetoHoldsAtomicallyAcrossRealtimeRuleUpdate() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));

        // 1. Ancora HOLD ativo (Guardian BETA) e SAFETY_VETO assinado irreversível (Warden 1) na época 1.
        vm.prank(GUARDIAN_BETA);
        safetyPlane.placeProposalHold(PROPOSAL_HELD, ReasonCodes.SAFETY_HOLD);
        assertEq(safetyPlane.proposalHoldEpochId(PROPOSAL_HELD), 1);

        bytes memory vetoSig = _signVeto(PROPOSAL_VETOED, ReasonCodes.SAFETY_VETO);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_VETOED,
            ReasonCodes.SAFETY_VETO,
            vetoSig,
            abi.encodePacked(warden1),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertEq(safetyPlane.signedVetoEpochId(PROPOSAL_VETOED), 1);

        // Apenas as 2 ações explicitamente aprovadas (época 1 e época 2 válida) podem invocar IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        // Na época 1 (flags relaxadas), PROPOSAL_UNREGISTERED passa, mas HOLD e SAFETY_VETO bloqueiam sem chat().
        ActionGate.GateResult memory r1 = gate.executeAction(
            PROPOSAL_UNREGISTERED,
            MODEL_ID,
            1,
            PROMPT,
            _signV1(PROPOSAL_UNREGISTERED, 1),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertTrue(r1.approved);
        assertEq(r1.reasonCode, ReasonCodes.APPROVED);

        ActionGate.GateResult memory rHeldBefore = gate.executeAction(
            PROPOSAL_HELD,
            MODEL_ID,
            2,
            PROMPT,
            _signV1(PROPOSAL_HELD, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(rHeldBefore.approved);
        assertEq(rHeldBefore.reasonCode, ReasonCodes.SAFETY_HOLD);

        ActionGate.GateResult memory rVetoBefore = gate.executeAction(
            PROPOSAL_VETOED,
            MODEL_ID,
            2,
            PROMPT,
            _signV1(PROPOSAL_VETOED, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(rVetoBefore.approved);
        assertEq(rVetoBefore.reasonCode, ReasonCodes.SAFETY_VETO);

        // 2. Troca atômica em tempo real para época 2 (POLICY_V2 + requireRegisteredClaim=true + requireActionScope=true).
        vm.warp(1_700_000_120);
        ISafetyPlane.AtomicPolicyEpoch memory epoch2Cfg = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_V2,
            policyVersion: 1,
            requireRegisteredClaim: true,
            requireActionScope: true,
            policyBundleHash: BUNDLE_HASH_V2,
            activatedAt: 0
        });
        _approveCommitPolicyEpoch(epoch2Cfg);
        vm.expectEmit(true, true, true, true, address(safetyPlane));
        emit ISafetyPlane.AtomicPolicyEpochCommitted(
            2, POLICY_V2, 1, true, true, BUNDLE_HASH_V2, uint64(block.timestamp)
        );
        vm.prank(warden2);
        safetyPlane.commitAtomicPolicyEpoch(epoch2Cfg);

        // Snapshot completo e projeções somente-leitura devem refletir época 2 sem dessincronização.
        ISafetyPlane.AtomicPolicyEpoch memory snap = safetyPlane.currentPolicyEpoch();
        assertEq(snap.epochId, 2);
        assertEq(snap.policyId, POLICY_V2);
        assertEq(snap.policyVersion, 1);
        assertTrue(snap.requireRegisteredClaim);
        assertTrue(snap.requireActionScope);
        assertEq(snap.policyBundleHash, BUNDLE_HASH_V2);
        assertEq(snap.activatedAt, uint64(block.timestamp));
        assertEq(safetyPlane.activePolicyId(), POLICY_V2);
        assertEq(safetyPlane.activePolicyVersion(), 1);
        assertTrue(safetyPlane.requireRegisteredClaim());
        assertTrue(safetyPlane.requireActionScope());

        // 3. HOLD e SAFETY_VETO ativos da época 1 permanecem invioláveis após swap para época 2.
        assertEq(
            uint8(safetyPlane.getProposalHoldState(PROPOSAL_HELD)), uint8(IGuardianHierarchy.ProposalHoldState.HELD)
        );
        assertTrue(safetyPlane.hasPermanentSafetyVeto(PROPOSAL_VETOED));

        ActionGate.GateResult memory rHeldAfter = gate.executeAction(
            PROPOSAL_HELD,
            MODEL_ID,
            2,
            PROMPT,
            _signV1(PROPOSAL_HELD, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(rHeldAfter.approved);
        assertEq(rHeldAfter.reasonCode, ReasonCodes.SAFETY_HOLD);

        ActionGate.GateResult memory rVetoAfter = gate.executeAction(
            PROPOSAL_VETOED,
            MODEL_ID,
            2,
            PROMPT,
            _signV1(PROPOSAL_VETOED, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(rVetoAfter.approved);
        assertEq(rVetoAfter.reasonCode, ReasonCodes.SAFETY_VETO);

        // evaluateAction emite SafetyVetoRecorded com (POLICY_V2, 1) mantendo o motivo SAFETY_HOLD / SAFETY_VETO.
        (bool holdAllowed, bytes32 holdReason) =
            safetyPlane.evaluateAction(PROPOSAL_HELD, MODEL_ID, signerKey, SCOPE_V2);
        assertFalse(holdAllowed);
        assertEq(holdReason, ReasonCodes.SAFETY_HOLD);

        (bool vetoAllowed, bytes32 vetoReason) =
            safetyPlane.evaluateAction(PROPOSAL_VETOED, MODEL_ID, signerKey, SCOPE_V2);
        assertFalse(vetoAllowed);
        assertEq(vetoReason, ReasonCodes.SAFETY_VETO);

        // 4. Sem janela parcial: PROPOSAL_UNREGISTERED falha imediatamente pelos dois novos flags da época 2.
        ActionGate.GateResult memory rNoScope = gate.executeAction(
            PROPOSAL_UNREGISTERED,
            MODEL_ID,
            2,
            PROMPT,
            _signV1(PROPOSAL_UNREGISTERED, 2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            safetyPlane.currentPolicyEpoch().epochId
        );
        assertFalse(rNoScope.approved);
        assertEq(rNoScope.reasonCode, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        ActionGate.GateResult memory rUnregV2 =
            gate.executeRequestV2(_buildSignedV2(PROPOSAL_UNREGISTERED, 2, SCOPE_V2));
        assertFalse(rUnregV2.approved);
        assertEq(rUnregV2.reasonCode, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);

        // Proposta válida com alegação registrada em POLICY_V2 e actionScope=SCOPE_V2 é aprovada.
        ActionGate.GateResult memory rValidV2 =
            gate.executeRequestV2(_buildSignedV2(PROPOSAL_V2_REGISTERED, 2, SCOPE_V2));
        assertTrue(rValidV2.approved);
        assertEq(rValidV2.reasonCode, ReasonCodes.APPROVED);

        // 5. Tentativas inválidas de transição revertem sem mutar a época 2 nem relaxar HOLD/SAFETY_VETO.
        ISafetyPlane.AtomicPolicyEpoch memory nonMonoEpoch = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_V1,
            policyVersion: 1,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: BUNDLE_HASH_V1,
            activatedAt: 0
        });
        _approveCommitPolicyEpoch(nonMonoEpoch);
        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.NonMonotonicPolicyEpoch.selector, uint64(2), uint64(2)));
        safetyPlane.commitAtomicPolicyEpoch(nonMonoEpoch);

        ISafetyPlane.AtomicPolicyEpoch memory revokedEpoch = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 3,
            policyId: POLICY_REVOKED,
            policyVersion: 1,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: keccak256("bundle:revoked"),
            activatedAt: 0
        });
        _approveCommitPolicyEpoch(revokedEpoch);
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.PolicyNotActive.selector, ReasonCodes.REJECTED_POLICY_REVOKED)
        );
        safetyPlane.commitAtomicPolicyEpoch(revokedEpoch);

        assertEq(safetyPlane.currentPolicyEpoch().epochId, 2);
        assertEq(safetyPlane.activePolicyId(), POLICY_V2);
        assertTrue(safetyPlane.requireRegisteredClaim());
        assertTrue(safetyPlane.requireActionScope());

        // 6. Setters parciais removidos não existem mais na superfície do contrato.
        (bool okSetPolicy,) =
            address(safetyPlane).call(abi.encodeWithSignature("setActivePolicy(bytes32,uint256)", POLICY_V1, 1));
        assertFalse(okSetPolicy);

        (bool okSetClaim,) =
            address(safetyPlane).call(abi.encodeWithSignature("setRequireRegisteredClaim(bool)", false));
        assertFalse(okSetClaim);

        (bool okSetScope,) = address(safetyPlane).call(abi.encodeWithSignature("setRequireActionScope(bool)", false));
        assertFalse(okSetScope);
    }

    /// @notice Garante que `commitAtomicPolicyEpoch` rejeita `policyBundleHash` nulo, timestamp futuro e não-Warden pós-bootstrap.
    function testCommitAtomicPolicyEpochRejectsInvalidInputsAndUnauthorizedCaller() public {
        ISafetyPlane.AtomicPolicyEpoch memory zeroHashEpoch = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_V2,
            policyVersion: 1,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: bytes32(0),
            activatedAt: 0
        });
        _approveCommitPolicyEpoch(zeroHashEpoch);
        vm.prank(warden2);
        vm.expectRevert(SafetyPlane.InvalidPolicyBundleHash.selector);
        safetyPlane.commitAtomicPolicyEpoch(zeroHashEpoch);

        uint64 futureTs = uint64(block.timestamp + 60);
        ISafetyPlane.AtomicPolicyEpoch memory futureEpoch = ISafetyPlane.AtomicPolicyEpoch({
            epochId: 2,
            policyId: POLICY_V2,
            policyVersion: 1,
            requireRegisteredClaim: false,
            requireActionScope: false,
            policyBundleHash: BUNDLE_HASH_V2,
            activatedAt: futureTs
        });
        _approveCommitPolicyEpoch(futureEpoch);
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.FuturePolicyEpochActivation.selector, futureTs, uint64(block.timestamp))
        );
        safetyPlane.commitAtomicPolicyEpoch(futureEpoch);

        vm.prank(address(0xBEEF));
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 2,
                policyId: POLICY_V2,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: BUNDLE_HASH_V2,
                activatedAt: 0
            })
        );
    }

    /// @notice Valida transição two-phase (`stagePolicyEpoch` + `activatePolicyEpoch`) com 1 escrita de storage
    ///         e preservação integral de `HOLD` e `SAFETY_VETO` pendentes.
    function testTwoPhaseStageAndActivatePolicyEpochPreservesVetosAndSingleSlotWrite() public {
        vm.prank(GUARDIAN_BETA);
        safetyPlane.placeProposalHold(PROPOSAL_HELD, ReasonCodes.SAFETY_HOLD);

        bytes memory vetoSig = _signVeto(PROPOSAL_VETOED, ReasonCodes.SAFETY_VETO);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_VETOED,
            ReasonCodes.SAFETY_VETO,
            vetoSig,
            abi.encodePacked(warden1),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Fase 1 (stage): grava candidato v2 sem alterar o epoch ativo (sob quórum 2-de-3 pós-bootstrap).
        _approveStagePolicyEpoch(POLICY_V2, 1, true, true);
        vm.prank(warden2);
        uint256 epoch2 = safetyPlane.stagePolicyEpoch(POLICY_V2, 1, true, true);
        assertEq(epoch2, 2);
        assertEq(safetyPlane.activeEpochId(), 1);
        assertEq(safetyPlane.activePolicyId(), POLICY_V1);
        assertFalse(safetyPlane.requireRegisteredClaim());
        assertFalse(safetyPlane.requireActionScope());

        // Proposta sem claim/escopo continua permitida sob epoch 1 enquanto epoch 2 está apenas staged.
        (bool allowedBeforeShift, bytes32 reasonBeforeShift) =
            safetyPlane.isActionAllowed(PROPOSAL_UNREGISTERED, MODEL_ID);
        assertTrue(allowedBeforeShift);
        assertEq(reasonBeforeShift, ReasonCodes.APPROVED);

        // Fase 2 (activate): consome quórum 2-de-3 (2 slots: _recoveryApprovals + recoveryNonce)
        // e promove activeEpochId em uma única escrita de storage de política (3 slots no total).
        _approveActivatePolicyEpoch(epoch2);
        vm.record();
        vm.prank(warden2);
        safetyPlane.activatePolicyEpoch(epoch2);
        (, bytes32[] memory writes) = vm.accesses(address(safetyPlane));
        assertEq(
            writes.length,
            3,
            "activatePolicyEpoch pos-bootstrap deve escrever apenas quorum (2 slots) + activeEpochId (1 slot)"
        );

        assertEq(safetyPlane.activeEpochId(), epoch2);
        assertEq(safetyPlane.activePolicyId(), POLICY_V2);
        assertEq(safetyPlane.activePolicyVersion(), 1);
        assertTrue(safetyPlane.requireRegisteredClaim());
        assertTrue(safetyPlane.requireActionScope());

        ISafetyPlane.AtomicPolicyEpoch memory activeEpoch = safetyPlane.getActivePolicyEpoch();
        assertEq(activeEpoch.epochId, 2);
        assertEq(activeEpoch.policyId, POLICY_V2);
        assertEq(activeEpoch.policyVersion, 1);
        assertTrue(activeEpoch.requireRegisteredClaim);
        assertTrue(activeEpoch.requireActionScope);

        // HOLD e SAFETY_VETO permanecem ativos após a transição two-phase.
        (bool heldAllowed, bytes32 heldReason) = safetyPlane.isActionAllowed(PROPOSAL_HELD, MODEL_ID, SCOPE_V2);
        assertFalse(heldAllowed);
        assertEq(heldReason, ReasonCodes.SAFETY_HOLD);

        (bool vetoAllowed, bytes32 vetoReason) = safetyPlane.isActionAllowed(PROPOSAL_VETOED, MODEL_ID, SCOPE_V2);
        assertFalse(vetoAllowed);
        assertEq(vetoReason, ReasonCodes.SAFETY_VETO);

        // Regras do epoch 2 entram em vigor atomicamente.
        (bool noScopeAllowed, bytes32 noScopeReason) = safetyPlane.isActionAllowed(PROPOSAL_V2_REGISTERED, MODEL_ID);
        assertFalse(noScopeAllowed);
        assertEq(noScopeReason, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);

        (bool unregAllowed, bytes32 unregReason) =
            safetyPlane.isActionAllowed(PROPOSAL_UNREGISTERED, MODEL_ID, SCOPE_V2);
        assertFalse(unregAllowed);
        assertEq(unregReason, ReasonCodes.REJECTED_UNREGISTERED_CLAIM);

        (bool cleanAllowed, bytes32 cleanReason) =
            safetyPlane.isActionAllowed(PROPOSAL_V2_REGISTERED, MODEL_ID, SCOPE_V2);
        assertTrue(cleanAllowed);
        assertEq(cleanReason, ReasonCodes.APPROVED);
    }

    /// @notice Garante reversão fail-closed ao ativar epoch staged cuja política foi revogada.
    function testActivatePolicyEpochRevertsWhenPolicyRevokedOrInactive() public {
        _approveStagePolicyEpoch(POLICY_V2, 1, true, true);
        vm.prank(warden2);
        uint256 epoch2 = safetyPlane.stagePolicyEpoch(POLICY_V2, 1, true, true);
        policyRegistry.revokePolicyVersion(POLICY_V2, 1, ReasonCodes.REJECTED_POLICY_REVOKED);

        _approveActivatePolicyEpoch(epoch2);
        vm.prank(warden2);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.PolicyNotActive.selector, ReasonCodes.REJECTED_POLICY_REVOKED)
        );
        safetyPlane.activatePolicyEpoch(epoch2);

        assertEq(safetyPlane.activeEpochId(), 1);
        assertEq(safetyPlane.activePolicyId(), POLICY_V1);
        assertFalse(safetyPlane.requireRegisteredClaim());
        assertFalse(safetyPlane.requireActionScope());
    }

    /// @notice Garante reversão ao tentar ativar epoch inexistente.
    function testActivatePolicyEpochRevertsWhenEpochNotStaged() public {
        _approveActivatePolicyEpoch(0);
        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.PolicyEpochNotFound.selector, 0));
        safetyPlane.activatePolicyEpoch(0);

        _approveActivatePolicyEpoch(99);
        vm.prank(warden2);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.PolicyEpochNotFound.selector, 99));
        safetyPlane.activatePolicyEpoch(99);
    }

    /// @notice Garante que pós-bootstrap `stagePolicyEpoch` e `activatePolicyEpoch` rejeitam `admin`,
    ///         terceiros não autorizados e 1-de-3 Warden, exigindo quórum 2-de-3 do `Warden Triumvirate`.
    function testStageAndActivatePolicyEpochRequireTriumvirateQuorumPostBootstrap() public {
        // Admin unilateral não pode executar stagePolicyEpoch pós-bootstrap.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.stagePolicyEpoch(POLICY_V2, 1, false, false);

        // Terceiro não autorizado também reverte com Unauthorized.
        vm.prank(address(0xBEEF));
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.stagePolicyEpoch(POLICY_V2, 1, false, false);

        // 1-de-3 Warden reverte com QuorumNotReached.
        bytes32 stageHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_STAGE_POLICY_EPOCH(),
            keccak256(abi.encode(POLICY_V2, uint256(1), false, false)),
            safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(stageHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, stageHash, uint8(1), uint8(2)));
        safetyPlane.stagePolicyEpoch(POLICY_V2, 1, false, false);

        // 2-de-3 Wardens completam stagePolicyEpoch com sucesso.
        vm.prank(warden2);
        safetyPlane.approveRecoveryAction(stageHash);
        vm.prank(warden2);
        uint256 epoch2 = safetyPlane.stagePolicyEpoch(POLICY_V2, 1, false, false);
        assertEq(epoch2, 2);

        // Admin unilateral não pode executar activatePolicyEpoch pós-bootstrap.
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.activatePolicyEpoch(epoch2);

        // Terceiro não autorizado também reverte com Unauthorized.
        vm.prank(address(0xBEEF));
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.activatePolicyEpoch(epoch2);

        // 1-de-3 Warden reverte com QuorumNotReached.
        bytes32 activateHash = safetyPlane.computeRecoveryActionHash(
            safetyPlane.RECOVERY_ACTIVATE_POLICY_EPOCH(), keccak256(abi.encode(epoch2)), safetyPlane.recoveryNonce()
        );
        vm.prank(warden1);
        safetyPlane.approveRecoveryAction(activateHash);
        vm.prank(warden1);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, activateHash, uint8(1), uint8(2)));
        safetyPlane.activatePolicyEpoch(epoch2);

        // 2-de-3 Wardens completam activatePolicyEpoch com sucesso.
        vm.prank(warden3);
        safetyPlane.approveRecoveryAction(activateHash);
        vm.prank(warden3);
        safetyPlane.activatePolicyEpoch(epoch2);
        assertEq(safetyPlane.activeEpochId(), epoch2);
    }
}
