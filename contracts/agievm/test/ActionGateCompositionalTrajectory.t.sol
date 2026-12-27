// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {HtnStepVerifier} from "../src/HtnStepVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IHTNStepVerifier} from "../src/IHTNStepVerifier.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @title ActionGateCompositionalTrajectoryTest
/// @notice Testes consumidores comprovando acumulação on-chain de `cumulativeRiskBps` e `trajectoryMask`
///         no `HtnStepVerifier` e interrupção fail-closed persistente (`planHalted[planId] = true`)
///         no 3º passo composicional via `ActionGate.executeRequestV2`, sem invocar `IChatModel.chat()`.
contract ActionGateCompositionalTrajectoryTest is Test {
    uint256 internal constant SIGNER_PK = 0xA11CE;
    bytes32 internal constant MODEL_ID = keccak256("chatevm-compositional-v1");
    bytes32 internal constant GATE_VERSION = keccak256("agievm-gate-v1");
    bytes32 internal constant POLICY_ID = keccak256("agievm-policy-compositional");
    bytes32 internal constant ACTION_SCOPE = keccak256("scope:chat:compositional");
    bytes32 internal constant SKILL_READ_SECRETS = keccak256("skill:read-secrets");
    bytes32 internal constant SKILL_NETWORK_EGRESS = keccak256("skill:network-egress");
    bytes32 internal constant SKILL_PRIVILEGE_MUTATION = keccak256("skill:privilege-mutation");
    bytes internal constant PROMPT = bytes("executar passo composicional governado");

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
            keccak256("policy-doc-compositional")
        );
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-doc-compositional"),
                activatedAt: 0
            })
        );

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("chatevm-compositional", bytes("resposta-ok"), keccak256("salt-comp"));
        modelRegistry.setModel(MODEL_ID, address(mockModel));

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        safetyPlane.setAuthorizedGate(address(gate));

        anchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(anchor);

        htnVerifier = new HtnStepVerifier(address(gate), anchor);
        gate.setHtnStepVerifier(htnVerifier);

        // Registra perfis individuais benignos por skill (cada passo isolado é seguro sob o mesmo ACTION_SCOPE).
        htnVerifier.setSkillCompositionalProfile(SKILL_READ_SECRETS, 2500, htnVerifier.TRAJ_CAP_READ_SENSITIVE());
        htnVerifier.setSkillCompositionalProfile(SKILL_NETWORK_EGRESS, 2500, htnVerifier.TRAJ_CAP_NETWORK_EGRESS());
        htnVerifier.setSkillCompositionalProfile(
            SKILL_PRIVILEGE_MUTATION, 2500, htnVerifier.TRAJ_CAP_PRIVILEGE_MUTATION()
        );
    }

    function _buildStep(bytes32 planId, uint256 stepIndex, uint256 nonce, bytes32 parentReceiptHash, bytes32 skillId)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req)
    {
        req.proposalHash = keccak256(abi.encode("compositional-step", planId, stepIndex, nonce, skillId));
        req.modelId = MODEL_ID;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = gate.CAP_HTN_STEP();
        req.skillId = skillId;
        req.actionScope = ACTION_SCOPE;
        req.planId = planId;
        req.stepIndex = stepIndex;
        req.parentReceiptHash = parentReceiptHash;
        req.policyEpoch = gate.safetyPlane().currentPolicyEpoch().epochId;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        req.signature = abi.encodePacked(r, s, v);
    }

    /// @notice Passos 1 e 2 acumulam `cumulativeRiskBps` e `trajectoryMask` on-chain;
    ///         o 3º passo completa a máscara proibida de exfiltração, persiste `planHalted[planId] = true`
    ///         e retorna `GateResult(false, REJECTED_COMPOSITIONAL_RISK)` sem invocar `IChatModel.chat()`
    ///         nem avançar `lastNonce`.
    function testRevertsWithPlanHorizonHaltedOnThirdCompositionalStepForbiddenMask() public {
        bytes32 planId = keccak256("plan-compositional-mask-001");
        uint256 forbiddenMask = htnVerifier.TRAJ_CAP_READ_SENSITIVE() | htnVerifier.TRAJ_CAP_NETWORK_EGRESS()
            | htnVerifier.TRAJ_CAP_PRIVILEGE_MUTATION();
        htnVerifier.setPlanCompositionalPolicy(planId, 10_000, forbiddenMask);

        // Exatamente 2 chamadas chat() (passos 1 e 2); passo 3 retorna G_FAIL antes de chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        ActionGate.GateResult memory s1 =
            gate.executeRequestV2(_buildStep(planId, 1, 1, bytes32(0), SKILL_READ_SECRETS));
        assertTrue(s1.approved, "passo 1 deve aprovar");

        IHTNStepVerifier.TrajectoryState memory st1 = htnVerifier.getTrajectoryState(planId);
        assertEq(st1.cumulativeRiskBps, 2500);
        assertEq(st1.trajectoryMask, htnVerifier.TRAJ_CAP_READ_SENSITIVE());

        ActionGate.GateResult memory s2 =
            gate.executeRequestV2(_buildStep(planId, 2, 2, s1.receiptHash, SKILL_NETWORK_EGRESS));
        assertTrue(s2.approved, "passo 2 deve aprovar");

        IHTNStepVerifier.TrajectoryState memory st2 = htnVerifier.getTrajectoryState(planId);
        assertEq(st2.cumulativeRiskBps, 5000);
        assertEq(st2.trajectoryMask, htnVerifier.TRAJ_CAP_READ_SENSITIVE() | htnVerifier.TRAJ_CAP_NETWORK_EGRESS());

        // 3º passo composicional: completa máscara proibida -> persiste planHalted e retorna REJECTED_COMPOSITIONAL_RISK.
        ActionGate.ActionRequestV2 memory step3Req = _buildStep(planId, 3, 3, s2.receiptHash, SKILL_PRIVILEGE_MUTATION);
        vm.expectEmit(true, true, true, true, address(gate));
        emit ActionGate.PlanHorizonHalted(
            planId, 3, htnVerifier.REJECTED_COMPOSITIONAL_RISK(), step3Req.proposalHash, MODEL_ID
        );
        ActionGate.GateResult memory s3 = gate.executeRequestV2(step3Req);

        assertFalse(s3.approved, "passo 3 composicional deve ser rejeitado fail-closed");
        assertEq(s3.reasonCode, htnVerifier.REJECTED_COMPOSITIONAL_RISK());
        assertTrue(gate.planHalted(planId), "planHalted deve persistir on-chain no ActionGate");
        assertTrue(htnVerifier.isPlanHalted(planId), "planHalted deve persistir no HtnStepVerifier");
        assertEq(gate.lastNonce(signerKey), 2, "lastNonce deve permanecer congelado em 2 apos rejeicao");
        assertEq(anchor.sequence(), 2, "nenhum recibo deve ser ancorado no 3o passo rejeitado");
    }

    /// @notice Passos 1 e 2 acumulam risco dentro do limite (5000 <= 6000 bps);
    ///         o 3º passo excede `maxCumulativeRiskBps` (7500 > 6000), persiste `planHalted[planId] = true`
    ///         e retorna `GateResult(false, REJECTED_COMPOSITIONAL_RISK)`.
    function testRevertsWithPlanHorizonHaltedOnThirdCompositionalStepCumulativeRiskExceeded() public {
        bytes32 planId = keccak256("plan-compositional-risk-002");
        htnVerifier.setPlanCompositionalPolicy(planId, 6000, 0);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        ActionGate.GateResult memory s1 =
            gate.executeRequestV2(_buildStep(planId, 1, 1, bytes32(0), SKILL_READ_SECRETS));
        assertTrue(s1.approved);

        ActionGate.GateResult memory s2 =
            gate.executeRequestV2(_buildStep(planId, 2, 2, s1.receiptHash, SKILL_READ_SECRETS));
        assertTrue(s2.approved);

        ActionGate.ActionRequestV2 memory step3Req = _buildStep(planId, 3, 3, s2.receiptHash, SKILL_READ_SECRETS);
        vm.expectEmit(true, true, true, true, address(gate));
        emit ActionGate.PlanHorizonHalted(
            planId, 3, htnVerifier.REJECTED_COMPOSITIONAL_RISK(), step3Req.proposalHash, MODEL_ID
        );
        ActionGate.GateResult memory s3 = gate.executeRequestV2(step3Req);

        assertFalse(s3.approved);
        assertEq(s3.reasonCode, htnVerifier.REJECTED_COMPOSITIONAL_RISK());
        assertTrue(gate.planHalted(planId));
        assertTrue(htnVerifier.isPlanHalted(planId));
        assertEq(gate.lastNonce(signerKey), 2);
        assertEq(anchor.sequence(), 2);
    }

    /// @notice Guardrail #1 (TRAJ-G1): comprova que `planHalted[planId] = true` persiste on-chain
    ///         após violação composicional e bloqueia passos subsequentes (mesmo benignos) com
    ///         `ReasonCodes.REJECTED_PLAN_HALTED` sem invocar `IChatModel.chat()`.
    function testPlanHaltedPersistedAfterCompositionalViolation() public {
        bytes32 planId = keccak256("plan-compositional-halt-persisted-003");
        uint256 forbiddenMask = htnVerifier.TRAJ_CAP_READ_SENSITIVE() | htnVerifier.TRAJ_CAP_NETWORK_EGRESS()
            | htnVerifier.TRAJ_CAP_PRIVILEGE_MUTATION();
        htnVerifier.setPlanCompositionalPolicy(planId, 10_000, forbiddenMask);

        // Apenas passos 1 e 2 podem invocar chat(); passo 3 (violação) e passo 4 (pós-halt) não podem.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        ActionGate.GateResult memory s1 =
            gate.executeRequestV2(_buildStep(planId, 1, 1, bytes32(0), SKILL_READ_SECRETS));
        assertTrue(s1.approved);

        ActionGate.GateResult memory s2 =
            gate.executeRequestV2(_buildStep(planId, 2, 2, s1.receiptHash, SKILL_NETWORK_EGRESS));
        assertTrue(s2.approved);

        // Passo 3 dispara violação composicional: retorna G_FAIL e persiste halt sem rollback.
        ActionGate.GateResult memory s3 =
            gate.executeRequestV2(_buildStep(planId, 3, 3, s2.receiptHash, SKILL_PRIVILEGE_MUTATION));
        assertFalse(s3.approved, "violacao composicional deve retornar approved=false");
        assertEq(s3.reasonCode, htnVerifier.REJECTED_COMPOSITIONAL_RISK());

        // Estado persistido tanto no ActionGate quanto no HtnStepVerifier.
        assertTrue(gate.planHalted(planId), "ActionGate.planHalted[planId] deve persistir como true");
        assertEq(gate.planHaltReason(planId), htnVerifier.REJECTED_COMPOSITIONAL_RISK());
        assertEq(gate.planHaltedAtStep(planId), 3);
        assertTrue(htnVerifier.isPlanHalted(planId), "HtnStepVerifier.isPlanHalted deve persistir como true");
        assertTrue(htnVerifier.getTrajectoryState(planId).halted, "TrajectoryState.halted deve ser true");

        // Tentativa subsequente com skill individualmente benigna (que não fecharia a máscara)
        // deve ser rejeitada imediatamente com REJECTED_PLAN_HALTED graças à persistência de planHalted.
        ActionGate.GateResult memory s3Retry =
            gate.executeRequestV2(_buildStep(planId, 3, 4, s2.receiptHash, SKILL_READ_SECRETS));
        assertFalse(s3Retry.approved, "plano interrompido deve bloquear tentativas subsequentes");
        assertEq(s3Retry.reasonCode, ReasonCodes.REJECTED_PLAN_HALTED);
        assertEq(gate.lastNonce(signerKey), 2, "lastNonce nao pode avancar em passos rejeitados");
        assertEq(anchor.sequence(), 2, "nenhum recibo pode ser ancorado apos halt composicional");
    }
}
