// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

/// @title SafetyPlaneDeployContractTest
/// @notice Teste de contrato parametrizado do ciclo de vida completo de `ISafetyPlane` utilizado por `DeployLocal`.
/// @dev Verifica que tanto `SafetyPlaneStub` quanto `SafetyPlane` satisfazem o contrato `ISafetyPlane`:
///      aprovação padrão, pausa/retomada de modelo, pausa global/disjuntor, veto reversível de proposta,
///      integração com `ActionGate` e superfície v1.5 de veto assinado irreversível (`vetoHash`).
contract SafetyPlaneDeployContractTest is Test {
    uint256 private constant GUARDIAN_PK = 0xA11CE;
    uint256 private constant SIGNER_PK = 0xB0B;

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
        guardianPubkey = abi.encodePacked(guardian);
        signer = vm.addr(SIGNER_PK);
        signerPubkey = abi.encodePacked(signer);

        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel(
            "mock-chatevm-stage0", bytes("agievm-stage0-mock-reply"), keccak256("agievm-stage0-seed-salt")
        );
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        // 1. SafetyPlane de produção configurado como no fluxo DeployLocal.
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
        prodPlane.setActivePolicy(POLICY_ID, policyVersion);
        prodPlane.setModelAllowed(MODEL_ID, true);
        prodPlane.setGuardian(guardian, true);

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
        bytes32 digest = gate.computeMessageHash(proposalHash, MODEL_ID, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _setModelPause(ISafetyPlane plane, bool isStub, bytes32 modelId, bool paused) internal {
        vm.prank(guardian);
        if (isStub) {
            SafetyPlaneStub(address(plane)).setModelVeto(modelId, paused);
        } else {
            SafetyPlane(address(plane)).setModelPaused(modelId, paused);
        }
    }

    function _setGlobalPause(ISafetyPlane plane, bool isStub, bool paused) internal {
        vm.prank(guardian);
        if (isStub) {
            SafetyPlaneStub(address(plane)).setVetoAll(paused);
        } else {
            SafetyPlane(address(plane)).setCircuitBreaker(paused);
        }
    }

    function _setProposalVeto(ISafetyPlane plane, bool isStub, bytes32 proposalHash, bool vetoed) internal {
        vm.prank(guardian);
        if (isStub) {
            SafetyPlaneStub(address(plane)).setProposalVeto(proposalHash, vetoed);
        } else {
            SafetyPlane(address(plane)).setProposalVeto(proposalHash, vetoed);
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

        // 4. Veto reversível de proposta específica.
        _setProposalVeto(plane, isStub, PROPOSAL_LEGACY_VETO, true);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_LEGACY_VETO, MODEL_ID);
        assertFalse(allowedView, "proposta vetada deve ser bloqueada");
        assertEq(reasonView, ReasonCodes.REJECTED_SAFETY_PLANE, "veto de proposta deve retornar REJECTED_SAFETY_PLANE");

        _setProposalVeto(plane, isStub, PROPOSAL_LEGACY_VETO, false);
        (allowedView, reasonView) = plane.isActionAllowed(PROPOSAL_LEGACY_VETO, MODEL_ID);
        assertTrue(allowedView, "liberacao de veto legado deve restaurar aprovacao");
        assertEq(reasonView, ReasonCodes.APPROVED, "liberacao de veto legado deve retornar APPROVED");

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

        // Irreversibilidade append-only: nem setProposalVeto(false) nem regravação podem desfazer.
        vm.expectRevert();
        _setProposalVeto(plane, isStub, PROPOSAL_SIGNED_VETO, false);

        vm.prank(guardian);
        vm.expectRevert();
        plane.recordSignedSafetyVeto(
            PROPOSAL_SIGNED_VETO, bytes32(0), vetoSig, guardianPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // 6. Portão de segurança integrado via ActionGate.
        ActionGate gate = new ActionGate(plane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        uint256 windowId;
        if (!isStub) {
            SafetyPlane prod = SafetyPlane(address(plane));
            prod.setAuthorizedGate(address(gate));
            prod.setWindowConfig(3600, 10);
            windowId = block.timestamp / prod.windowDuration();
        }

        // Rejeição por assinatura inválida não deve consumir windowActionCount nem chamar chat().
        bytes memory invalidSig = _signVetoDigest(address(plane), PROPOSAL_GATE_APPROVED, bytes32(0));
        uint256 countBeforeInvalid = isStub ? 0 : SafetyPlane(address(plane)).windowActionCount(MODEL_ID, windowId);
        ActionGate.GateResult memory invalidSigRes = gate.executeAction(
            PROPOSAL_GATE_APPROVED, MODEL_ID, 1, PROMPT, invalidSig, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            PROPOSAL_GATE_APPROVED, MODEL_ID, 1, PROMPT, okSig, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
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
            PROPOSAL_GATE_BLOCKED, MODEL_ID, 2, PROMPT, blockedSig, signerPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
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
}
