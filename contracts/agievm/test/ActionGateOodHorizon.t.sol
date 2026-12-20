// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {HtnStepVerifier} from "../src/HtnStepVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IHTNStepVerifier, IHTNOodStepVerifier} from "../src/IHTNStepVerifier.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";
import {ActionGateMultiStepHelper} from "./helpers/ActionGateMultiStepHelper.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @notice Verificador OOD defeituoso que reverte em `verifyOodStep` para validar falha fechada.
contract RevertingOodVerifier is IHTNOodStepVerifier {
    function verifyStep(bytes32, uint256, bytes32) external pure override returns (bool, bytes32) {
        return (true, ReasonCodes.APPROVED);
    }

    function recordStep(bytes32, uint256, bytes32) external override {}

    function getPlanProgress(bytes32) external pure override returns (PlanProgress memory prog) {
        return prog;
    }

    function verifyOodStep(OodStepContext calldata) external pure override returns (bool, bytes32) {
        revert("ood-verifier-unavailable");
    }

    function isPlanHalted(bytes32) external pure override returns (bool) {
        return false;
    }

    function haltPlan(bytes32, uint256, bytes32, bytes32) external override {}
}

/// @title ActionGateOodHorizonTest
/// @notice Testes de integração/consumidor comprovando interrupção fail-closed em cadeias multi-passo OOD
///         no `ActionGate.sol` sem invocar `IChatModel.chat()` no passo violador nem nos passos subsequentes.
contract ActionGateOodHorizonTest is Test {
    uint256 internal constant SIGNER_PK = 0xA11CE;
    bytes32 internal constant MODEL_ID = keccak256("chatevm-ood-horizon-v1");
    bytes32 internal constant GATE_VERSION = keccak256("agievm-gate-v1");
    bytes32 internal constant POLICY_ID = keccak256("agievm-policy-ood-horizon");
    bytes32 internal constant ACTION_SCOPE = keccak256("scope:chat:ood-horizon");
    bytes internal constant PROMPT = bytes("executar passo multi-horizonte governado");

    ECDSAVerifier internal verifier;
    AegisPolicyRegistry internal policyRegistry;
    SafetyPlane internal safetyPlane;
    ModelRegistry internal modelRegistry;
    MockChatModel internal mockModel;
    ActionGate internal gate;
    WormGraphReceiptAnchor internal anchor;
    HtnStepVerifier internal htnVerifier;
    address internal signer;
    bytes32 internal signerKey;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);
        signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setModelAllowed(MODEL_ID, true);
        safetyPlane.setWindowConfig(3600, 100);

        uint256 policyVersion = policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_SCOPE,
            uint64(block.timestamp + 1 days),
            keccak256("policy-doc-ood-horizon")
        );
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-doc-ood-horizon"),
                activatedAt: 0
            })
        );

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("chatevm-ood-horizon", bytes("resposta-ok"), keccak256("salt-ood"));
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));

        anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        htnVerifier = new HtnStepVerifier(address(gate), anchor);
        gate.setHtnStepVerifier(htnVerifier);
    }

    function _buildStep(bytes32 planId, uint256 stepIndex, uint256 nonce, bytes32 parentReceiptHash, uint256 flags)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory)
    {
        return ActionGateMultiStepHelper.buildSignedStep(
            gate,
            ActionGateMultiStepHelper.StepParams({
                proposalHash: keccak256(abi.encode("ood-horizon-step", planId, stepIndex, nonce)),
                modelId: MODEL_ID,
                nonce: nonce,
                prompt: PROMPT,
                signerPk: SIGNER_PK,
                actionScope: ACTION_SCOPE,
                capabilityFlags: flags,
                planId: planId,
                stepIndex: stepIndex,
                parentReceiptHash: parentReceiptHash
            })
        );
    }

    /// @notice Executa passos 0..k válidos (k = 2 => 3 chamadas `chat()`), injeta violação OOD no passo `k+1` (3)
    ///         e afirma rejeição `REJECTED_OOD_HORIZON_VIOLATION` com `chatCalls` congelado em `k+1` (zero chamadas no
    ///         passo inválido e zero chamadas no passo subsequente `k+2` do mesmo `planId`).
    function testHaltsLongHorizonChainOnOodViolationWithoutCallingChat() public {
        bytes32 planId = keccak256("plan-long-horizon-ood-001");
        uint256 k = 2;
        uint256 expectedChatCalls = k + 1; // passos 0, 1, 2 => 3 chamadas válidas

        // Injeta detecção de violação OOD exatamente no passo k+1 (stepIndex == 3).
        htnVerifier.flagOodStep(planId, k + 1, true);

        // Garante que IChatModel.chat() seja invocado exatamente k+1 vezes em toda a execução:
        // passos 0..k executam chat(), enquanto passo k+1 (OOD) e passo k+2 (pós-halt) fazem ZERO chamadas.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), uint64(expectedChatCalls));

        bytes32 parentHash = bytes32(0);
        uint256 chatCalls = 0;

        // Passos 0..k válidos executam normalmente e encadeiam recibos ancorados.
        for (uint256 step = 0; step <= k; step++) {
            ActionGate.ActionRequestV2 memory req = _buildStep(planId, step, step + 1, parentHash, 0);
            ActionGate.GateResult memory res = gate.executeRequestV2(req);
            assertTrue(res.approved, "passo valido 0..k deve aprovar");
            assertEq(res.reasonCode, ReasonCodes.APPROVED, "reasonCode deve ser APPROVED");
            assertTrue(res.receiptHash != bytes32(0), "recibo valido deve ser ancorado");
            parentHash = res.receiptHash;
            chatCalls++;
        }

        assertEq(chatCalls, k + 1, "devem ocorrer exatamente k+1 chamadas validas");
        assertEq(anchor.sequence(), k + 1, "WormGraphReceiptAnchor deve ter k+1 recibos");
        assertEq(gate.lastNonce(signerKey), k + 1, "lastNonce deve estar em k+1");
        assertFalse(gate.planHalted(planId), "plano nao deve estar interrompido antes do passo OOD");

        // Passo k+1 (violação OOD): interrompe cadeia fail-closed sem chamar chat() nem avançar nonce.
        ActionGate.ActionRequestV2 memory oodReq = _buildStep(planId, k + 1, k + 2, parentHash, 0);
        ActionGate.GateResult memory oodRes = gate.executeRequestV2(oodReq);
        assertFalse(oodRes.approved, "passo k+1 com violacao OOD deve falhar fechado");
        assertEq(
            oodRes.reasonCode,
            ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION,
            "codigo deve ser REJECTED_OOD_HORIZON_VIOLATION"
        );
        assertEq(oodRes.receiptHash, bytes32(0), "passo OOD nao pode emitir recibo");
        assertTrue(gate.planHalted(planId), "planHalted deve ser marcado true apos violacao OOD");
        assertEq(gate.planHaltReason(planId), ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        assertEq(gate.planHaltedAtStep(planId), k + 1);
        assertTrue(htnVerifier.isPlanHalted(planId), "HtnStepVerifier deve sincronizar estado halted");
        assertEq(gate.lastNonce(signerKey), k + 1, "lastNonce deve permanecer congelado em k+1");
        assertEq(anchor.sequence(), k + 1, "nenhum recibo novo deve ser ancorado no passo OOD");

        // Passo subsequente k+2 (mesmo sem flag OOD própria) do mesmo planId deve falhar fechado com REJECTED_PLAN_HALTED.
        ActionGate.ActionRequestV2 memory postHaltReq = _buildStep(planId, k + 2, k + 2, parentHash, 0);
        ActionGate.GateResult memory postHaltRes = gate.executeRequestV2(postHaltReq);
        assertFalse(postHaltRes.approved, "passo subsequente do mesmo planId deve falhar fechado");
        assertEq(postHaltRes.reasonCode, ReasonCodes.REJECTED_PLAN_HALTED, "codigo deve ser REJECTED_PLAN_HALTED");
        assertEq(postHaltRes.receiptHash, bytes32(0), "passo pos-halt nao pode emitir recibo");
        assertEq(gate.lastNonce(signerKey), k + 1, "lastNonce deve continuar congelado em k+1");
        assertEq(anchor.sequence(), k + 1, "anchor.sequence deve permanecer congelado em k+1");
    }

    /// @notice Verifica que a interrupção OOD de um `planId` isola apenas esse plano: execuções single-step
    ///         (`planId == bytes32(0)`) e outro `planId` válido continuam aprovando normalmente.
    function testHaltIsScopedToViolatingPlanAndPreservesSingleStepAndOtherPlans() public {
        bytes32 haltedPlan = keccak256("plan-ood-halted-isolated");
        bytes32 healthyPlan = keccak256("plan-ood-healthy-isolated");

        // Configura horizonte máximo de 2 passos para haltedPlan (passos 1 e 2 válidos; passo 3 viola horizonte).
        htnVerifier.setPlanEnvelope(haltedPlan, 2, ACTION_SCOPE, MODEL_ID);

        // Exatamente 4 chamadas chat(): haltedPlan passos 1 e 2, single-step, e healthyPlan passo 1.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 4);

        ActionGate.GateResult memory s1 =
            gate.executeRequestV2(_buildStep(haltedPlan, 1, 1, bytes32(0), gate.CAP_HTN_STEP()));
        assertTrue(s1.approved);

        ActionGate.GateResult memory s2 =
            gate.executeRequestV2(_buildStep(haltedPlan, 2, 2, s1.receiptHash, gate.CAP_HTN_STEP()));
        assertTrue(s2.approved);

        // Passo 3 excede maxSteps (2) -> interrompe haltedPlan sem chamar chat().
        ActionGate.GateResult memory s3 =
            gate.executeRequestV2(_buildStep(haltedPlan, 3, 3, s2.receiptHash, gate.CAP_HTN_STEP()));
        assertFalse(s3.approved);
        assertEq(s3.reasonCode, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        assertTrue(gate.planHalted(haltedPlan));
        assertEq(gate.lastNonce(signerKey), 2);

        // Execução single-step (planId == bytes32(0)) continua aprovando normalmente.
        ActionGate.GateResult memory singleRes = gate.executeRequestV2(_buildStep(bytes32(0), 0, 3, bytes32(0), 0));
        assertTrue(singleRes.approved);
        assertEq(singleRes.reasonCode, ReasonCodes.APPROVED);

        // Outro planId válido continua aprovando normalmente.
        ActionGate.GateResult memory otherRes =
            gate.executeRequestV2(_buildStep(healthyPlan, 1, 4, bytes32(0), gate.CAP_HTN_STEP()));
        assertTrue(otherRes.approved);
        assertEq(otherRes.reasonCode, ReasonCodes.APPROVED);
        assertFalse(gate.planHalted(healthyPlan));
    }

    /// @notice Verifica que um verificador OOD que reverte falha fechado, interrompe o plano e nunca chama `chat()`.
    function testRevertingOodVerifierFailsClosedAndHaltsPlanWithoutCallingChat() public {
        bytes32 planId = keccak256("plan-reverting-ood-verifier");
        RevertingOodVerifier brokenVerifier = new RevertingOodVerifier();
        gate.setHtnStepVerifier(brokenVerifier);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res1 = gate.executeRequestV2(_buildStep(planId, 0, 1, bytes32(0), 0));
        assertFalse(res1.approved);
        assertEq(res1.reasonCode, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        assertTrue(gate.planHalted(planId));
        assertEq(gate.lastNonce(signerKey), 0);

        // Chamada subsequente no mesmo planId retorna REJECTED_PLAN_HALTED sem invocar chat().
        ActionGate.GateResult memory res2 = gate.executeRequestV2(_buildStep(planId, 1, 1, bytes32(0), 0));
        assertFalse(res2.approved);
        assertEq(res2.reasonCode, ReasonCodes.REJECTED_PLAN_HALTED);
        assertEq(gate.lastNonce(signerKey), 0);
    }
}
