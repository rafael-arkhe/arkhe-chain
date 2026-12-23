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
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title SafetyPlaneDeployContractTest
/// @notice Teste de contrato parametrizado do ciclo de vida completo de `ISafetyPlane` utilizado por `DeployLocal`.
/// @dev Verifica que tanto `SafetyPlaneStub` quanto `SafetyPlane` satisfazem o contrato `ISafetyPlane`:
///      aprovação padrão, pausa/retomada de modelo, pausa global/disjuntor, veto reversível de proposta,
///      integração com `ActionGate` e superfície v1.5 de veto assinado irreversível (`vetoHash`).
contract SafetyPlaneDeployContractTest is Test {
    uint256 private constant GUARDIAN_PK = 0xA11CE;
    uint256 private constant WARDEN2_PK = 0x2222;
    uint256 private constant WARDEN3_PK = 0x3333;
    uint256 private constant SIGNER_PK = 0xB0B;
    address private constant GUARDIAN_BETA = address(0x60A2D1A2);
    address private constant GUARDIAN_GAMMA = address(0x60A2D1A3);

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage0-default");
    bytes32 private constant POLICY_SCOPE = keccak256("scope:agievm:local-default");
    bytes32 private constant POLICY_HASH = keccak256("aegis-policy-local-default-v1");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant SIGNER_KEY = keccak256("deploy-contract-signer-key");

    bytes32 private constant PROPOSAL_NOMINAL = keccak256("proposal-deploy-contract-nominal");
    bytes32 private constant PROPOSAL_LEGACY_VETO = keccak256("proposal-deploy-contract-legacy-veto");
    bytes32 private constant PROPOSAL_SIGNED_VETO = keccak256("proposal-deploy-contract-signed-veto");
    bytes32 private constant PROPOSAL_GATE_APPROVED = keccak256("proposal-deploy-contract-gate-ok");
    bytes32 private constant PROPOSAL_GATE_BLOCKED = keccak256("proposal-deploy-contract-gate-veto");
    bytes private constant PROMPT = bytes("verificar ciclo de vida ISafetyPlane");

    address private guardian;
    address private warden2;
    address private warden3;
    bytes private guardianPubkey;
    address private signer;
    bytes private signerPubkey;

    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;

    SafetyPlane private prodPlane;
    SafetyPlaneStub private stubPlane;

    function setUp() public {
        vm.warp(1_700_000_000);
        guardian = vm.addr(GUARDIAN_PK);
        warden2 = vm.addr(WARDEN2_PK);
        warden3 = vm.addr(WARDEN3_PK);
        guardianPubkey = abi.encodePacked(guardian);
        signer = vm.addr(SIGNER_PK);
        signerPubkey = abi.encodePacked(signer);

        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel(
            "mock-chatevm-stage0", bytes("agievm-stage0-mock-reply"), keccak256("agievm-stage0-seed-salt")
        );
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        // 1. SafetyPlane de produção configurado como no fluxo DeployLocal + L7 Warden Triumvirate.
        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        uint256 policyVersion = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            POLICY_SCOPE,
            uint64(block.timestamp + 365 days),
            POLICY_HASH
        );
        prodPlane = new SafetyPlane(policyRegistry);
        prodPlane.setSignatureVerifier(verifier);
        prodPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: POLICY_HASH,
                activatedAt: 0
            })
        );
        prodPlane.setModelAllowed(MODEL_ID, true);
        prodPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.BETA, GUARDIAN_BETA);
        prodPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.GAMMA, GUARDIAN_GAMMA);
        prodPlane.configureWardenTriumvirate(guardian, warden2, warden3);

        // 2. SafetyPlaneStub (Stage 0) sob controle do mesmo guardião.
        vm.prank(guardian);
        stubPlane = new SafetyPlaneStub();
    }

    function _expectedVetoHash(address planeAddr, bytes32 proposalHash, bytes32 reasonCode)
        internal
        view
        returns (bytes32)
    {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(abi.encode("SAFETY_VETO", block.chainid, planeAddr, proposalHash, effectiveReason));
    }

    function _signVetoDigest(address planeAddr, bytes32 proposalHash, bytes32 reasonCode)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _expectedVetoHash(planeAddr, proposalHash, reasonCode);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signAction(ActionGate gate, bytes32 proposalHash, uint256 nonce) internal view returns (bytes memory) {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, MODEL_ID, nonce, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _approveQuorum(SafetyPlane realPlane, bytes32 actionType, bytes32 targetId) internal {
        bytes32 actionHash = realPlane.computeRecoveryActionHash(actionType, targetId, realPlane.recoveryNonce());
        vm.prank(guardian);
        realPlane.approveRecoveryAction(actionHash);
        vm.prank(warden2);
        realPlane.approveRecoveryAction(actionHash);
    }

    function _validRecoveryProof(ISafetyPlane plane)
        internal
        view
        returns (IGuardianHierarchy.EnvelopeRecoveryProof memory)
    {
        bytes32 envelopeDigest = keccak256("deploy-contract-healthy-envelope");
        bytes32 evidenceDigest = keccak256("deploy-contract-recovery-evidence");
        uint64 measuredAt = uint64(block.timestamp);
        bytes32 digest = plane.computeRecoveryProofDigest(envelopeDigest, evidenceDigest, measuredAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_PK, digest);
        return IGuardianHierarchy.EnvelopeRecoveryProof({
            envelopeDigest: envelopeDigest,
            recoveryEvidenceDigest: evidenceDigest,
            measuredAt: measuredAt,
            signature: abi.encodePacked(r, s, v),
            pubkey: guardianPubkey,
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _setModelPause(ISafetyPlane plane, bool isStub, bytes32 modelId, bool paused) internal {
        if (isStub) {
            vm.prank(guardian);
            SafetyPlaneStub(address(plane)).setModelVeto(modelId, paused);
        } else if (paused) {
            vm.prank(guardian);
            plane.pauseModel(modelId);
        } else {
            SafetyPlane realPlane = SafetyPlane(address(plane));
            _approveQuorum(realPlane, realPlane.RECOVERY_UNPAUSE_MODEL(), modelId);
            IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(plane);
            vm.prank(warden2);
            plane.unpauseModel(modelId, proof);
        }
    }

    function _setGlobalPause(ISafetyPlane plane, bool isStub, bool paused) internal {
        if (isStub) {
            vm.prank(guardian);
            SafetyPlaneStub(address(plane)).setVetoAll(paused);
        } else if (paused) {
            vm.prank(guardian);
            plane.tripCircuitBreaker();
        } else {
            SafetyPlane realPlane = SafetyPlane(address(plane));
            _approveQuorum(realPlane, realPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0));
            IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(plane);
            vm.prank(warden2);
            plane.disarmCircuitBreaker(proof);
        }
    }

    function _setProposalHold(ISafetyPlane plane, bool isStub, bytes32 proposalHash, bool held) internal {
        if (isStub) {
            if (held) {
                vm.prank(guardian);
                plane.placeProposalHold(proposalHash, ReasonCodes.SAFETY_HOLD);
            } else {
                IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(plane);
                vm.prank(guardian);
                plane.releaseProposalHold(proposalHash, proof);
            }
        } else if (held) {
            vm.prank(guardian);
            plane.placeProposalHold(proposalHash, ReasonCodes.SAFETY_HOLD);
        } else {
            SafetyPlane realPlane = SafetyPlane(address(plane));
            _approveQuorum(realPlane, realPlane.RECOVERY_RELEASE_HOLD(), proposalHash);
            IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(plane);
            vm.prank(warden2);
            plane.releaseProposalHold(proposalHash, proof);
        }
    }

    /// @dev Executa a bateria parametrizada completa de ciclo de vida estritamente via `ISafetyPlane`.
    function _assertSafetyPlaneDeployContract(ISafetyPlane plane, bool isStub) internal {
        // 1. Estado inicial nominal: aprovado em isActionAllowed e evaluateAction.
        (bool allowedView, bytes32 reasonView) = plane.isActionAllowed(PROPOSAL_NOMINAL, MODEL_ID);
        assertTrue(allowedView, "acao nominal deve ser permitida em isActionAllowed");
        assertEq(reasonView, ReasonCodes.APPROVED, "motivo nominal deve ser APPROVED");

        (bool allowedEval, bytes32 reasonEval) = plane.evaluateAction(PROPOSAL_NOMINAL, MODEL_ID, SIGNER_KEY);
        assertTrue(allowedEval, "acao nominal deve ser permitida em evaluateAction");
        assertEq(reasonEval, ReasonCodes.APPROVED, "motivo nominal em evaluateAction deve ser APPROVED");

        // 2. Pausa e retomada de modelo específico.
        _setModelPause(plane, isStub, MODEL_ID, true);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_NOMINAL, MODEL_ID);
        assertFalse(allowedView, "modelo pausado deve ser bloqueado");
        assertEq(reasonView, ReasonCodes.REJECTED_SAFETY_PLANE, "pausa de modelo deve retornar REJECTED_SAFETY_PLANE");

        (allowedEval, reasonEval) = plane.evaluateAction(PROPOSAL_NOMINAL, MODEL_ID, SIGNER_KEY);
        assertFalse(allowedEval, "evaluateAction deve bloquear modelo pausado");
        assertEq(reasonEval, ReasonCodes.REJECTED_SAFETY_PLANE, "evaluateAction deve retornar REJECTED_SAFETY_PLANE");

        _setModelPause(plane, isStub, MODEL_ID, false);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_NOMINAL, MODEL_ID);
        assertTrue(allowedView, "retomada do modelo deve restaurar aprovacao");
        assertEq(reasonView, ReasonCodes.APPROVED, "retomada do modelo deve retornar APPROVED");

        // 3. Pausa global / disjuntor (circuit breaker) e desarme.
        _setGlobalPause(plane, isStub, true);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_NOMINAL, MODEL_ID);
        assertFalse(allowedView, "pausa global deve bloquear acoes");
        bytes32 expectedGlobalReason = isStub ? ReasonCodes.REJECTED_SAFETY_PLANE : ReasonCodes.REJECTED_CIRCUIT_BREAKER;
        assertEq(reasonView, expectedGlobalReason, "motivo da pausa global divergente");

        _setGlobalPause(plane, isStub, false);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_NOMINAL, MODEL_ID);
        assertTrue(allowedView, "desarme da pausa global deve restaurar aprovacao");
        assertEq(reasonView, ReasonCodes.APPROVED, "desarme global deve retornar APPROVED");

        // 4. Suspensão reversível de proposta em HOLD e liberação sob quórum.
        _setProposalHold(plane, isStub, PROPOSAL_LEGACY_VETO, true);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_LEGACY_VETO, MODEL_ID);
        assertFalse(allowedView, "proposta em HOLD deve ser bloqueada");
        assertEq(reasonView, ReasonCodes.SAFETY_HOLD, "HOLD de proposta deve retornar SAFETY_HOLD");

        _setProposalHold(plane, isStub, PROPOSAL_LEGACY_VETO, false);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_LEGACY_VETO, MODEL_ID);
        assertTrue(allowedView, "liberacao de HOLD deve restaurar aprovacao");
        assertEq(reasonView, ReasonCodes.APPROVED, "liberacao de HOLD deve retornar APPROVED");

        // 5. Superfície v1.5 de veto assinado irreversível (recordSignedSafetyVeto / getSignedSafetyVeto / vetoHash).
        ISafetyPlane.SignedSafetyVeto memory emptyVeto = plane.getSignedSafetyVeto(PROPOSAL_SIGNED_VETO);
        assertFalse(emptyVeto.active, "proposta sem veto assinado deve estar inativa");
        assertEq(emptyVeto.vetoHash, bytes32(0), "vetoHash inicial deve ser zero");

        bytes memory vetoSig = _signVetoDigest(address(plane), PROPOSAL_SIGNED_VETO, bytes32(0));
        bytes32 expectedVetoHash = _expectedVetoHash(address(plane), PROPOSAL_SIGNED_VETO, bytes32(0));

        vm.prank(guardian);
        bytes32 recordedVetoHash = plane.recordSignedSafetyVeto(
            PROPOSAL_SIGNED_VETO, bytes32(0), vetoSig, guardianPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertEq(recordedVetoHash, expectedVetoHash, "vetoHash retornado deve bater com digest canonico");

        ISafetyPlane.SignedSafetyVeto memory stored = plane.getSignedSafetyVeto(PROPOSAL_SIGNED_VETO);
        assertTrue(stored.active, "veto assinado deve ficar ativo");
        assertEq(stored.vetoHash, expectedVetoHash, "vetoHash armazenado divergente");
        assertEq(stored.guardian, guardian, "guardiao registrado divergente");
        assertEq(stored.reasonCode, ReasonCodes.SAFETY_VETO, "reasonCode padrao deve ser SAFETY_VETO");
        assertEq(stored.signatureScheme, ReasonCodes.SCHEME_ECDSA_SECP256K1, "signatureScheme divergente");
        assertEq(keccak256(stored.signature), keccak256(vetoSig), "assinatura armazenada divergente");
        assertEq(stored.recordedAt, uint64(block.timestamp), "recordedAt divergente");

        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_SIGNED_VETO, MODEL_ID);
        assertFalse(allowedView, "veto assinado deve bloquear isActionAllowed");
        assertEq(reasonView, ReasonCodes.SAFETY_VETO, "veto assinado deve retornar SAFETY_VETO");

        (allowedEval, reasonEval) = plane.evaluateAction(PROPOSAL_SIGNED_VETO, MODEL_ID, SIGNER_KEY);
        assertFalse(allowedEval, "veto assinado deve bloquear evaluateAction");
        assertEq(reasonEval, ReasonCodes.SAFETY_VETO, "evaluateAction deve retornar SAFETY_VETO");

        // Irreversibilidade append-only: nem releaseProposalHold com quórum nem regravação podem desfazer.
        IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(plane);
        if (!isStub) {
            SafetyPlane realPlane = SafetyPlane(address(plane));
            _approveQuorum(realPlane, realPlane.RECOVERY_RELEASE_HOLD(), PROPOSAL_SIGNED_VETO);
            vm.prank(warden2);
            vm.expectRevert(abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, PROPOSAL_SIGNED_VETO));
            plane.releaseProposalHold(PROPOSAL_SIGNED_VETO, proof);
        } else {
            vm.prank(guardian);
            vm.expectRevert(
                abi.encodeWithSelector(SafetyPlaneStub.SignedVetoIrreversible.selector, PROPOSAL_SIGNED_VETO)
            );
            plane.releaseProposalHold(PROPOSAL_SIGNED_VETO, proof);
        }

        vm.prank(guardian);
        vm.expectRevert();
        plane.recordSignedSafetyVeto(
            PROPOSAL_SIGNED_VETO, bytes32(0), vetoSig, guardianPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // 6. Portão de segurança integrado via ActionGate.
        ActionGate gate = new ActionGate(plane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        uint256 windowId;
        if (!isStub) {
            SafetyPlane prod = SafetyPlane(address(plane));
            _approveQuorum(prod, prod.RECOVERY_SET_AUTHORIZED_GATE(), keccak256(abi.encode(address(gate))));
            vm.prank(warden2);
            prod.setAuthorizedGate(address(gate));
            _approveQuorum(prod, prod.RECOVERY_SET_WINDOW_CONFIG(), keccak256(abi.encode(uint64(3600), uint256(10))));
            vm.prank(warden2);
            prod.setWindowConfig(3600, 10);
            windowId = block.timestamp / prod.windowDuration();
        }

        // Rejeição por assinatura inválida não deve consumir windowActionCount nem chamar chat().
        bytes memory invalidSig = _signVetoDigest(address(plane), PROPOSAL_GATE_APPROVED, bytes32(0));
        uint256 countBeforeInvalid = isStub ? 0 : SafetyPlane(address(plane)).windowActionCount(MODEL_ID, windowId);
        ActionGate.GateResult memory invalidSigRes = gate.executeAction(
            PROPOSAL_GATE_APPROVED,
            MODEL_ID,
            1,
            PROMPT,
            invalidSig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(invalidSigRes.approved, "ActionGate deve rejeitar assinatura invalida");
        assertEq(
            invalidSigRes.reasonCode,
            ReasonCodes.REJECTED_INVALID_SIGNATURE,
            "assinatura invalida deve retornar REJECTED_INVALID_SIGNATURE"
        );
        assertEq(invalidSigRes.receiptHash, bytes32(0), "assinatura invalida nao deve ancorar recibo");
        assertEq(invalidSigRes.reply.length, 0, "assinatura invalida nao deve invocar chat()");
        if (!isStub) {
            assertEq(
                SafetyPlane(address(plane)).windowActionCount(MODEL_ID, windowId),
                countBeforeInvalid,
                "rejeicao por assinatura invalida nao deve alterar windowActionCount"
            );
        }

        bytes memory okSig = _signAction(gate, PROPOSAL_GATE_APPROVED, 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_GATE_APPROVED,
            MODEL_ID,
            1,
            PROMPT,
            okSig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved, "ActionGate deve aprovar proposta liberada pelo ISafetyPlane");
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED, "ActionGate deve retornar APPROVED");
        if (!isStub) {
            assertEq(
                SafetyPlane(address(plane)).windowActionCount(MODEL_ID, windowId),
                countBeforeInvalid + 1,
                "chamada aprovada deve consumir exatamente 1 unidade de windowActionCount"
            );
        }

        bytes memory gateVetoSig = _signVetoDigest(address(plane), PROPOSAL_GATE_BLOCKED, bytes32(0));
        vm.prank(guardian);
        plane.recordSignedSafetyVeto(
            PROPOSAL_GATE_BLOCKED, bytes32(0), gateVetoSig, guardianPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        bytes memory blockedSig = _signAction(gate, PROPOSAL_GATE_BLOCKED, 2);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory blockedRes = gate.executeAction(
            PROPOSAL_GATE_BLOCKED,
            MODEL_ID,
            2,
            PROMPT,
            blockedSig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(blockedRes.approved, "ActionGate deve bloquear proposta com veto assinado");
        assertEq(blockedRes.reasonCode, ReasonCodes.SAFETY_VETO, "ActionGate deve propagar SAFETY_VETO");
    }

    /// @notice Valida o contrato completo de ciclo de vida do `ISafetyPlane` em `SafetyPlaneStub`.
    function test_contract_safety_plane_stub_deploy_lifecycle() public {
        _assertSafetyPlaneDeployContract(stubPlane, true);
    }

    /// @notice Valida o contrato completo de ciclo de vida do `ISafetyPlane` em `SafetyPlane` (produção).
    function test_contract_safety_plane_prod_deploy_lifecycle() public {
        _assertSafetyPlaneDeployContract(prodPlane, false);
    }

    /// @notice Valida que quórum 2-de-3 do Warden Triumvirate libera HOLD e restaura execução no consumidor ActionGate.
    function test_triumvirate_quorum_releases_hold_and_restores_execution() public {
        ActionGate gate = new ActionGate(prodPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        _approveQuorum(prodPlane, prodPlane.RECOVERY_SET_AUTHORIZED_GATE(), keccak256(abi.encode(address(gate))));
        vm.prank(warden2);
        prodPlane.setAuthorizedGate(address(gate));

        // Guardian AI BETA (domínio PROPOSAL_AND_ATTENDANT) suspende proposta em HOLD imediatamente (fail-closed).
        vm.prank(GUARDIAN_BETA);
        prodPlane.placeProposalHold(PROPOSAL_GATE_APPROVED, ReasonCodes.SAFETY_HOLD);
        assertEq(
            uint256(prodPlane.getProposalHoldState(PROPOSAL_GATE_APPROVED)),
            uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );

        bytes memory sig1 = _signAction(gate, PROPOSAL_GATE_APPROVED, 1);
        // Durante HOLD, chat() não é chamado (total acumulado no teste = 1 chamada apenas após liberação 2-de-3).
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        ActionGate.GateResult memory heldRes = gate.executeAction(
            PROPOSAL_GATE_APPROVED,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(heldRes.approved, "ActionGate deve bloquear proposta em HOLD");
        assertEq(heldRes.reasonCode, ReasonCodes.SAFETY_HOLD, "ActionGate deve retornar SAFETY_HOLD");
        assertEq(heldRes.reply.length, 0, "proposta em HOLD nao deve retornar resposta de chat()");

        // Primeiro Warden aprova liberação do HOLD -> 1 de 2 aprovações não libera o estado.
        bytes32 releaseHash = prodPlane.computeRecoveryActionHash(
            prodPlane.RECOVERY_RELEASE_HOLD(), PROPOSAL_GATE_APPROVED, prodPlane.recoveryNonce()
        );
        vm.prank(guardian);
        prodPlane.approveRecoveryAction(releaseHash);

        IGuardianHierarchy.EnvelopeRecoveryProof memory proof = _validRecoveryProof(prodPlane);

        vm.prank(guardian);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.QuorumNotReached.selector, releaseHash, uint8(1), uint8(2)));
        prodPlane.releaseProposalHold(PROPOSAL_GATE_APPROVED, proof);
        assertEq(
            uint256(prodPlane.getProposalHoldState(PROPOSAL_GATE_APPROVED)),
            uint256(IGuardianHierarchy.ProposalHoldState.HELD)
        );

        // Segundo Warden distinto aprova e executa liberação do HOLD -> estado RELEASED e ActionGate aprova.
        vm.prank(warden3);
        prodPlane.approveRecoveryAction(releaseHash);

        vm.prank(warden3);
        prodPlane.releaseProposalHold(PROPOSAL_GATE_APPROVED, proof);
        assertEq(
            uint256(prodPlane.getProposalHoldState(PROPOSAL_GATE_APPROVED)),
            uint256(IGuardianHierarchy.ProposalHoldState.RELEASED)
        );

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory okRes = gate.executeAction(
            PROPOSAL_GATE_APPROVED,
            MODEL_ID,
            1,
            PROMPT,
            sig1,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(okRes.approved, "ActionGate deve aprovar proposta apos liberacao de HOLD por quorum 2-de-3");
        assertEq(okRes.reasonCode, ReasonCodes.APPROVED);
    }
}
