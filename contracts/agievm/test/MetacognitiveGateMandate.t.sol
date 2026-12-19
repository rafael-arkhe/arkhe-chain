// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IAcalAblationAttestor} from "../src/IAcalAblationAttestor.sol";
import {IEd25519Verifier} from "../src/IEd25519Verifier.sol";
import {IModelVersionPromoter, MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SolidityL2NormVerifier} from "../src/SolidityL2NormVerifier.sol";

contract MockEd25519ForMandateTest is IEd25519Verifier {
    mapping(bytes32 => bytes32) private _validSignatures;

    function registerValidSignature(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey) external {
        _validSignatures[keccak256(abi.encodePacked(messageHash, pubkey))] = keccak256(signature);
    }

    function verifyEd25519(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        public
        view
        override
        returns (bool)
    {
        if (pubkey.length != 32 || signature.length != 64) {
            return false;
        }
        bytes32 expected = _validSignatures[keccak256(abi.encodePacked(messageHash, pubkey))];
        return expected != bytes32(0) && expected == keccak256(signature);
    }

    function verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (verifyEd25519(messageHash, signature, pubkey)) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function verifyMessage(bytes calldata message, bytes calldata signature, bytes calldata pubkey)
        external
        view
        override
        returns (bool)
    {
        return verifyEd25519(keccak256(message), signature, pubkey);
    }

    function supportedScheme() external pure override returns (bytes32) {
        return ReasonCodes.SCHEME_ED25519;
    }
}

contract RevertingVersionPromoter is IModelVersionPromoter {
    error SimulatedVersionRegistryRevert();

    function computeModelId(string calldata modelName, string calldata modelVersion)
        external
        pure
        override
        returns (bytes32)
    {
        return keccak256(abi.encode(modelName, modelVersion));
    }

    function registerAndPromote(string calldata, string calldata, address) external pure override returns (bytes32) {
        revert SimulatedVersionRegistryRevert();
    }
}

/// @title MetacognitiveGateMandateTest
/// @notice Falsificadores de mandato conjunto DAODAO + Agents DAO e atomicidade de promoção.
contract MetacognitiveGateMandateTest is Test {
    bytes private constant TRAINER_PUBKEY = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    address private constant DAODAO_ADDR = address(0xDA01);
    address private constant AGENTS_DAO_ADDR = address(0xDA02);

    bytes32 private initialHash;
    bytes32 private hashV1;
    bytes32 private hashV2;
    bytes private weightsV0;
    bytes private weightsV1;
    bytes private weightsV2;

    string private constant MODEL_NAME = "arkhe-pilot-model";
    string private constant MODEL_V1 = "1.0.0";

    MockEd25519ForMandateTest private verifier;
    SolidityL2NormVerifier private l2Verifier;
    ModelRegistry private registry;
    MetacognitiveGate private gate;
    MockChatModel private modelV1;

    function setUp() public {
        vm.warp(1_765_600_000);
        verifier = new MockEd25519ForMandateTest();
        l2Verifier = new SolidityL2NormVerifier();
        weightsV0 = l2Verifier.packScalar(0);
        weightsV1 = l2Verifier.packScalar(1_000_000);
        weightsV2 = l2Verifier.packScalar(2_000_000);
        initialHash = keccak256(weightsV0);
        hashV1 = keccak256(weightsV1);
        hashV2 = keccak256(weightsV2);
        registry = new ModelRegistry();
        modelV1 = new MockChatModel("pilot-v1", bytes("reply-v1"), keccak256("salt-v1"));

        MetacognitiveGate.GatePolicy memory policy = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 1
        });

        string[] memory scopes = new string[](1);
        scopes[0] = "lifelong_projector.encoder";

        bytes[] memory signers = new bytes[](1);
        signers[0] = TRAINER_PUBKEY;

        gate = new MetacognitiveGate(
            verifier, l2Verifier, registry, policy, scopes, signers, initialHash, DAODAO_ADDR, AGENTS_DAO_ADDR
        );
        registry.setGateAdapter(address(gate));
    }

    function _proposal(bytes32 proposalId, bytes32 modelId, bytes32 hashAfter)
        internal
        view
        returns (MetacognitiveGate.Proposal memory)
    {
        bytes memory wAfter = hashAfter == hashV1 ? weightsV1 : weightsV2;
        return MetacognitiveGate.Proposal({
            proposalId: proposalId,
            newModelId: modelId,
            newModelAddress: address(modelV1),
            modelHashBefore: initialHash,
            modelHashAfter: hashAfter,
            deltaNorm: hashAfter == hashV1 ? 1_000_000 : 2_000_000,
            recomputedDeltaNorm: hashAfter == hashV1 ? 1_000_000 : 2_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: weightsV0,
            weightsAfterPacked: wAfter
        });
    }

    function _sign(MetacognitiveGate.Proposal memory p) internal returns (bytes memory sig) {
        bytes32 digest = gate.computeProposalDigest(p);
        sig = abi.encodePacked(keccak256(abi.encodePacked("R", digest)), keccak256(abi.encodePacked("S", digest)));
        verifier.registerValidSignature(digest, sig, TRAINER_PUBKEY);
    }

    function _signedAblation(bytes32 tag)
        internal
        returns (IAcalAblationAttestor.AblationEvidence memory ev, bytes32 digest, bytes memory sig)
    {
        ev = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256(abi.encodePacked("acal-mandate-bench-", tag)),
            baselineAnchor: keccak256(abi.encodePacked("acal-baseline-", tag)),
            lesionedAnchor: keccak256(abi.encodePacked("acal-lesioned-", tag)),
            seedCount: 20,
            pValueFp: 10_000,
            effectSizeFp: 300_000,
            lesionDegraded: true
        });
        digest = gate.computeAblationDigest(ev);
        sig = abi.encodePacked(keccak256(abi.encodePacked("AR", digest)), keccak256(abi.encodePacked("AS", digest)));
        verifier.registerValidSignature(digest, sig, TRAINER_PUBKEY);
    }

    /// 1. Proposta com assinatura Ed25519 válida mas SEM mandato retorna REJECTED_NO_MANDATE e preserva estado.
    function test_missing_mandate_returns_rejected_no_mandate() public {
        bytes32 modelId = keccak256(abi.encode(MODEL_NAME, MODEL_V1));
        MetacognitiveGate.Proposal memory p = _proposal(keccak256("prop-missing"), modelId, hashV1);
        bytes memory sig = _sign(p);

        MetacognitiveGate.GateDecision memory d = gate.evaluateAndRegister(p, sig, TRAINER_PUBKEY);

        assertFalse(d.approved);
        assertEq(d.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));
        assertEq(gate.ledgerLength(), 1);
        assertEq(gate.ledgerEntry(0).status, ReasonCodes.REJECTED_NO_MANDATE);
    }

    /// 2. Mandato emitido por apenas uma DAO (somente DAODAO ou somente Agents DAO) retorna REJECTED_NO_MANDATE.
    function test_single_dao_only_mandate_returns_rejected_no_mandate() public {
        bytes32 modelId = keccak256(abi.encode(MODEL_NAME, MODEL_V1));
        uint64 expiresAt = uint64(block.timestamp + 1 days);

        // Caso A: somente DAODAO
        bytes32 propDaoOnly = keccak256("prop-daodao-only");
        MetacognitiveGate.Proposal memory p1 = _proposal(propDaoOnly, modelId, hashV1);
        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propDaoOnly, modelId, hashV1, expiresAt);

        MetacognitiveGate.GateDecision memory d1 = gate.evaluateAndRegister(p1, _sign(p1), TRAINER_PUBKEY);
        assertFalse(d1.approved);
        assertEq(d1.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));

        // Caso B: somente Agents DAO
        bytes32 propAgentsOnly = keccak256("prop-agents-only");
        MetacognitiveGate.Proposal memory p2 = _proposal(propAgentsOnly, modelId, hashV1);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propAgentsOnly, modelId, hashV1, expiresAt);

        MetacognitiveGate.GateDecision memory d2 = gate.evaluateAndRegister(p2, _sign(p2), TRAINER_PUBKEY);
        assertFalse(d2.approved);
        assertEq(d2.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));
    }

    /// 3. Mandato divergente (newModelId ou modelHashAfter diferente) retorna REJECTED_NO_MANDATE.
    function test_mismatched_mandate_returns_rejected_no_mandate() public {
        bytes32 approvedModelId = keccak256(abi.encode(MODEL_NAME, MODEL_V1));
        bytes32 otherModelId = keccak256(abi.encode(MODEL_NAME, "2.0.0"));
        bytes32 propId = keccak256("prop-mismatch");
        uint64 expiresAt = uint64(block.timestamp + 1 days);

        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propId, approvedModelId, hashV1, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propId, approvedModelId, hashV1, expiresAt);

        // Divergência de newModelId
        MetacognitiveGate.Proposal memory pBadModel = _proposal(propId, otherModelId, hashV1);
        MetacognitiveGate.GateDecision memory dBadModel =
            gate.evaluateAndRegister(pBadModel, _sign(pBadModel), TRAINER_PUBKEY);
        assertFalse(dBadModel.approved);
        assertEq(dBadModel.status, ReasonCodes.REJECTED_NO_MANDATE);

        // Divergência de modelHashAfter
        MetacognitiveGate.Proposal memory pBadHash = _proposal(propId, approvedModelId, hashV2);
        MetacognitiveGate.GateDecision memory dBadHash =
            gate.evaluateAndRegister(pBadHash, _sign(pBadHash), TRAINER_PUBKEY);
        assertFalse(dBadHash.approved);
        assertEq(dBadHash.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));
    }

    /// 4. Mandato expirado (block.timestamp > expiresAt) ou revogado retorna REJECTED_NO_MANDATE.
    function test_expired_and_revoked_mandates_return_rejected_no_mandate() public {
        bytes32 modelId = keccak256(abi.encode(MODEL_NAME, MODEL_V1));
        uint64 expiresAt = uint64(block.timestamp + 1 hours);

        // Caso A: expirado
        bytes32 propExp = keccak256("prop-expired");
        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propExp, modelId, hashV1, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propExp, modelId, hashV1, expiresAt);

        vm.warp(expiresAt + 1);
        MetacognitiveGate.Proposal memory pExp = _proposal(propExp, modelId, hashV1);
        MetacognitiveGate.GateDecision memory dExp = gate.evaluateAndRegister(pExp, _sign(pExp), TRAINER_PUBKEY);
        assertFalse(dExp.approved);
        assertEq(dExp.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));

        // Caso B: revogado por uma das DAOs
        bytes32 propRev = keccak256("prop-revoked");
        uint64 futureExp = uint64(block.timestamp + 1 days);
        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propRev, modelId, hashV1, futureExp);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propRev, modelId, hashV1, futureExp);
        vm.prank(AGENTS_DAO_ADDR);
        gate.revokeMandate(propRev);

        MetacognitiveGate.Proposal memory pRev = _proposal(propRev, modelId, hashV1);
        MetacognitiveGate.GateDecision memory dRev = gate.evaluateAndRegister(pRev, _sign(pRev), TRAINER_PUBKEY);
        assertFalse(dRev.approved);
        assertEq(dRev.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));
    }

    /// 5. Reversão no ModelVersionRegistry reverte atomicamente tanto ModelRegistry quanto MetacognitiveGate.
    function test_atomic_promote_revert_rolls_back_both_registries() public {
        RevertingVersionPromoter revertingPromoter = new RevertingVersionPromoter();
        vm.prank(DAODAO_ADDR);
        gate.setModelVersionRegistry(revertingPromoter);
        vm.prank(AGENTS_DAO_ADDR);
        gate.setModelVersionRegistry(revertingPromoter);

        bytes32 modelId = revertingPromoter.computeModelId(MODEL_NAME, MODEL_V1);
        bytes32 propId = keccak256("prop-atomic-rollback");
        uint64 expiresAt = uint64(block.timestamp + 1 days);

        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propId, modelId, hashV1, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propId, modelId, hashV1, expiresAt);

        MetacognitiveGate.Proposal memory p = _proposal(propId, modelId, hashV1);
        bytes memory sig = _sign(p);
        (IAcalAblationAttestor.AblationEvidence memory ev, bytes32 ablDigest, bytes memory ablSig) =
            _signedAblation(propId);

        vm.expectRevert(RevertingVersionPromoter.SimulatedVersionRegistryRevert.selector);
        gate.evaluateAndRegisterWithPromotion(
            p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V1, ev, ablDigest, ablSig, TRAINER_PUBKEY
        );

        // Nenhuma mutação persiste após o revert atômico.
        assertEq(gate.activeModelHash(), initialHash);
        assertEq(registry.activeModelId(), bytes32(0));
        assertEq(registry.resolve(modelId), address(0));
        assertEq(gate.ledgerLength(), 0);
        assertFalse(gate.consumedProposalIds(propId));
    }

    /// 6. Deployer não possui privilégio unilateral; rotação exige consenso dual-DAO.
    function test_deployer_cannot_mutate_authorities_and_dual_dao_consensus_rotates() public {
        address newDaoDao = address(0xD002);
        address newAgentsDao = address(0xA002);

        // Deployer (este contrato de teste) é rejeitado com Unauthorized.
        vm.expectRevert(MetacognitiveGate.Unauthorized.selector);
        gate.setDaoAuthorities(newDaoDao, newAgentsDao);

        RevertingVersionPromoter promoter = new RevertingVersionPromoter();
        vm.expectRevert(MetacognitiveGate.Unauthorized.selector);
        gate.setModelVersionRegistry(promoter);

        // Apenas uma DAO não efetiva a rotação.
        vm.prank(DAODAO_ADDR);
        gate.setDaoAuthorities(newDaoDao, newAgentsDao);
        assertEq(gate.daoDaoAuthority(), DAODAO_ADDR);
        assertEq(gate.agentsDaoAuthority(), AGENTS_DAO_ADDR);

        // Segunda DAO conclui consenso dual-DAO e efetiva a rotação.
        vm.prank(AGENTS_DAO_ADDR);
        gate.setDaoAuthorities(newDaoDao, newAgentsDao);
        assertEq(gate.daoDaoAuthority(), newDaoDao);
        assertEq(gate.agentsDaoAuthority(), newAgentsDao);
    }

    /// 7. Integração real MetacognitiveGate -> ModelRegistry com requirePinBeforePromote ativo executa
    ///    registro, pin atômico, atualização de activeModelId e rotação de pin com eventos consistentes.
    function test_evaluate_and_register_with_promotion_succeeds_when_require_pin_before_promote_enabled() public {
        vm.prank(DAODAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(registry)));
        vm.prank(AGENTS_DAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(registry)));

        registry.setRequirePinBeforePromote(true);
        assertTrue(registry.requirePinBeforePromote());

        bytes32 modelIdV1 = registry.computeModelId(MODEL_NAME, MODEL_V1);
        bytes32 propIdV1 = keccak256("prop-atomic-pin-v1");
        uint64 expiresAt = uint64(block.timestamp + 1 days);

        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propIdV1, modelIdV1, hashV1, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propIdV1, modelIdV1, hashV1, expiresAt);

        MetacognitiveGate.Proposal memory p1 = _proposal(propIdV1, modelIdV1, hashV1);
        bytes memory sig1 = _sign(p1);
        (IAcalAblationAttestor.AblationEvidence memory ev1, bytes32 ablDigest1, bytes memory ablSig1) =
            _signedAblation(propIdV1);

        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionRegistered(modelIdV1, MODEL_NAME, MODEL_V1, address(modelV1));
        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionPinned(modelIdV1, MODEL_NAME, MODEL_V1, address(modelV1));
        vm.expectEmit(true, true, true, true, address(registry));
        emit ModelRegistry.ActiveModelUpdated(modelIdV1, modelIdV1, address(modelV1));
        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionPromoted(modelIdV1, MODEL_NAME, MODEL_V1, address(modelV1));

        MetacognitiveGate.GateDecision memory d1 = gate.evaluateAndRegisterWithPromotion(
            p1, sig1, TRAINER_PUBKEY, MODEL_NAME, MODEL_V1, ev1, ablDigest1, ablSig1, TRAINER_PUBKEY
        );

        assertTrue(d1.approved);
        assertEq(d1.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assertEq(registry.activeModelId(), modelIdV1);
        assertEq(registry.resolve(modelIdV1), address(modelV1));
        assertTrue(registry.isPinned(MODEL_NAME, MODEL_V1));
        assertEq(registry.pinnedVersion(MODEL_NAME), MODEL_V1);
        assertEq(registry.activeVersion(MODEL_NAME), MODEL_V1);

        // Segunda promoção substitui o pin anterior pela nova versão atomicamente.
        MockChatModel modelV2 = new MockChatModel("pilot-v2", bytes("reply-v2"), keccak256("salt-v2"));
        string memory modelV2Ver = "2.0.0";
        bytes32 modelIdV2 = registry.computeModelId(MODEL_NAME, modelV2Ver);
        bytes32 propIdV2 = keccak256("prop-atomic-pin-v2");

        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propIdV2, modelIdV2, hashV2, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propIdV2, modelIdV2, hashV2, expiresAt);

        MetacognitiveGate.Proposal memory p2 = MetacognitiveGate.Proposal({
            proposalId: propIdV2,
            newModelId: modelIdV2,
            newModelAddress: address(modelV2),
            modelHashBefore: hashV1,
            modelHashAfter: hashV2,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: weightsV1,
            weightsAfterPacked: weightsV2
        });
        bytes memory sig2 = _sign(p2);
        (IAcalAblationAttestor.AblationEvidence memory ev2, bytes32 ablDigest2, bytes memory ablSig2) =
            _signedAblation(propIdV2);

        MetacognitiveGate.GateDecision memory d2 = gate.evaluateAndRegisterWithPromotion(
            p2, sig2, TRAINER_PUBKEY, MODEL_NAME, modelV2Ver, ev2, ablDigest2, ablSig2, TRAINER_PUBKEY
        );

        assertTrue(d2.approved);
        assertEq(d2.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assertEq(registry.activeModelId(), modelIdV2);
        assertEq(registry.resolve(modelIdV2), address(modelV2));
        assertFalse(registry.isPinned(MODEL_NAME, MODEL_V1));
        assertTrue(registry.isPinned(MODEL_NAME, modelV2Ver));
        assertEq(registry.pinnedVersion(MODEL_NAME), modelV2Ver);
        assertEq(registry.activeVersion(MODEL_NAME), modelV2Ver);
    }
}
