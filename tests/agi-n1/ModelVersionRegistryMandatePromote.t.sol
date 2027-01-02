// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IEd25519Verifier} from "@agievm/IEd25519Verifier.sol";
import {IModelVersionPromoter, MetacognitiveGate} from "@agievm/MetacognitiveGate.sol";
import {MockChatModel} from "@agievm/MockChatModel.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {SolidityL2NormVerifier} from "@agievm/SolidityL2NormVerifier.sol";

contract MockEd25519AgiN1 is IEd25519Verifier {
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

/// @title ModelVersionRegistryMandatePromoteTest
/// @notice Falsificadores de promoção atômica no `ModelRegistry` consolidado da AGIEVM via
///         `MetacognitiveGate` com mandato dual-DAO e bloqueio de `promote()` direto por EOA admin.
contract ModelVersionRegistryMandatePromoteTest is Test {
    bytes private constant TRAINER_PUBKEY = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    address private constant DAODAO_ADDR = address(0xDA01);
    address private constant AGENTS_DAO_ADDR = address(0xDA02);

    bytes32 private initialHash;
    bytes32 private hashV1;
    bytes32 private hashV2;
    bytes private weightsV0;
    bytes private weightsV1;
    bytes private weightsV2;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_V1 = "1.0.0";
    string private constant MODEL_V2 = "2.0.0";

    MockEd25519AgiN1 private verifier;
    SolidityL2NormVerifier private l2Verifier;
    ModelRegistry private modelRegistry;
    MetacognitiveGate private gate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;

    function setUp() public {
        vm.warp(1_765_600_000);
        verifier = new MockEd25519AgiN1();
        l2Verifier = new SolidityL2NormVerifier();
        weightsV0 = l2Verifier.packScalar(0);
        weightsV1 = l2Verifier.packScalar(1_000_000);
        weightsV2 = l2Verifier.packScalar(1_000_000);
        initialHash = keccak256(weightsV0);
        hashV1 = keccak256(weightsV1);
        hashV2 = keccak256(weightsV2);
        modelRegistry = new ModelRegistry();
        modelV1 = new MockChatModel("n1-v1", bytes("reply-v1"), keccak256("salt-1"));
        modelV2 = new MockChatModel("n1-v2", bytes("reply-v2"), keccak256("salt-2"));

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
            verifier, l2Verifier, modelRegistry, policy, scopes, signers, initialHash, DAODAO_ADDR, AGENTS_DAO_ADDR
        );
        vm.prank(DAODAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(modelRegistry)));
        vm.prank(AGENTS_DAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(modelRegistry)));

        modelRegistry.setGateAdapter(address(gate));
    }

    function _sign(MetacognitiveGate.Proposal memory p) internal returns (bytes memory sig) {
        bytes32 digest = gate.computeProposalDigest(p);
        sig = abi.encodePacked(keccak256(abi.encodePacked("R", digest)), keccak256(abi.encodePacked("S", digest)));
        verifier.registerValidSignature(digest, sig, TRAINER_PUBKEY);
    }

    function _issueDualMandate(bytes32 propId, bytes32 modelId, bytes32 hashAfter) internal {
        uint64 expiresAt = uint64(block.timestamp + 1 days);
        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(propId, modelId, hashAfter, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(propId, modelId, hashAfter, expiresAt);
    }

    /// 1. Falsificador de promoção atômica: mandato dual-DAO registra e promove a versão exata
    ///    no `ModelRegistry` consolidado em uma única transação.
    function test_dual_dao_mandate_registers_and_promotes_atomically() public {
        bytes32 modelV1Id = modelRegistry.computeModelId(MODEL_NAME, MODEL_V1);
        bytes32 propId = keccak256("prop-atomic-v1");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelV1Id,
            newModelAddress: address(modelV1),
            modelHashBefore: initialHash,
            modelHashAfter: hashV1,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: weightsV0,
            weightsAfterPacked: weightsV1
        });

        _issueDualMandate(propId, modelV1Id, hashV1);
        bytes memory sig = _sign(p);

        MetacognitiveGate.GateDecision memory d =
            gate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V1);

        assertTrue(d.approved);
        assertEq(d.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);

        assertEq(modelRegistry.activeModelId(), modelV1Id);
        assertEq(modelRegistry.resolve(modelV1Id), address(modelV1));
        assertEq(modelRegistry.activeVersion(MODEL_NAME), MODEL_V1);
        (address resolvedAddr, string memory exactVersion,) = modelRegistry.resolveVersion(MODEL_NAME, MODEL_V1);
        assertEq(resolvedAddr, address(modelV1));
        assertEq(exactVersion, MODEL_V1);
        assertTrue(modelRegistry.getVersionRecord(MODEL_NAME, MODEL_V1).promoted);
    }

    /// 2. Falsificador de rollback atômico: se `ModelRegistry` reverter ao promover uma versão
    ///    inválida (alias mutável `"latest"`), `ModelRegistry` e `MetacognitiveGate` revertem completamente.
    function test_revert_in_version_registry_rolls_back_model_registry_completely() public {
        string memory invalidAlias = "latest";
        bytes32 modelAliasId = modelRegistry.computeModelId(MODEL_NAME, invalidAlias);
        bytes32 propId = keccak256("prop-atomic-invalid-alias-revert");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelAliasId,
            newModelAddress: address(modelV2),
            modelHashBefore: initialHash,
            modelHashAfter: hashV2,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: weightsV0,
            weightsAfterPacked: weightsV2
        });

        _issueDualMandate(propId, modelAliasId, hashV2);
        bytes memory sig = _sign(p);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.InvalidModelVersion.selector, invalidAlias));
        gate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, invalidAlias);

        assertEq(modelRegistry.activeModelId(), bytes32(0));
        assertEq(modelRegistry.resolve(modelAliasId), address(0));
        assertEq(modelRegistry.activeVersion(MODEL_NAME), "");
        assertEq(gate.activeModelHash(), initialHash);
        assertFalse(gate.consumedProposalIds(propId));
    }

    /// 2b. Promoção com pin atômico: com `requirePinBeforePromote == true`,
    ///    `gate.evaluateAndRegisterWithPromotion` registra, aplica pin atômico e promove com eventos consistentes.
    function test_evaluate_and_register_with_promotion_succeeds_when_require_pin_before_promote_enabled() public {
        modelRegistry.setRequirePinBeforePromote(true);
        assertTrue(modelRegistry.requirePinBeforePromote());

        bytes32 modelV2Id = modelRegistry.computeModelId(MODEL_NAME, MODEL_V2);
        bytes32 propId = keccak256("prop-atomic-pin-v2");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelV2Id,
            newModelAddress: address(modelV2),
            modelHashBefore: initialHash,
            modelHashAfter: hashV2,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: weightsV0,
            weightsAfterPacked: weightsV2
        });

        _issueDualMandate(propId, modelV2Id, hashV2);
        bytes memory sig = _sign(p);

        vm.expectEmit(true, true, false, true, address(modelRegistry));
        emit ModelRegistry.ModelVersionRegistered(modelV2Id, MODEL_NAME, MODEL_V2, address(modelV2));
        vm.expectEmit(true, true, false, true, address(modelRegistry));
        emit ModelRegistry.ModelVersionPinned(modelV2Id, MODEL_NAME, MODEL_V2, address(modelV2));
        vm.expectEmit(true, true, true, true, address(modelRegistry));
        emit ModelRegistry.ActiveModelUpdated(modelV2Id, modelV2Id, address(modelV2));
        vm.expectEmit(true, true, false, true, address(modelRegistry));
        emit ModelRegistry.ModelVersionPromoted(modelV2Id, MODEL_NAME, MODEL_V2, address(modelV2));

        MetacognitiveGate.GateDecision memory d =
            gate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V2);

        assertTrue(d.approved);
        assertEq(d.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assertEq(modelRegistry.activeModelId(), modelV2Id);
        assertEq(modelRegistry.resolve(modelV2Id), address(modelV2));
        assertTrue(modelRegistry.isPinned(MODEL_NAME, MODEL_V2));
        assertEq(modelRegistry.pinnedVersion(MODEL_NAME), MODEL_V2);
        assertEq(modelRegistry.activeVersion(MODEL_NAME), MODEL_V2);
        assertTrue(modelRegistry.getVersionRecord(MODEL_NAME, MODEL_V2).promoted);
    }

    /// 3. Falsificador de promoção não autorizada: chamada direta a `ModelRegistry.promote` ou
    ///    `registerAndPromote` pelo EOA admin sem `MetacognitiveGate` reverte com `Unauthorized`.
    function test_direct_admin_eoa_promote_reverts_with_unauthorized() public {
        assertEq(modelRegistry.deployer(), address(this));

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        modelRegistry.promote(MODEL_NAME, MODEL_V1);

        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        modelRegistry.promote(MODEL_NAME, MODEL_V1);

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        modelRegistry.registerAndPromote(MODEL_NAME, MODEL_V1, address(modelV1));
    }

    /// 4. Seam MG-1: proposta com `deltaNorm` falsificado ou pesos incompatíveis é rejeitada
    ///    com `REJECTED_FALSIFIED_METRICS` sem registrar nem promover no `ModelRegistry`.
    function test_mg1_seam_rejects_falsified_packed_weights_without_promoting() public {
        bytes32 modelV1Id = modelRegistry.computeModelId(MODEL_NAME, MODEL_V1);
        bytes32 propId = keccak256("prop-seam-mg1-falsified");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelV1Id,
            newModelAddress: address(modelV1),
            modelHashBefore: initialHash,
            modelHashAfter: hashV1,
            deltaNorm: 999_000,
            recomputedDeltaNorm: 999_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: weightsV0,
            weightsAfterPacked: weightsV1
        });

        _issueDualMandate(propId, modelV1Id, hashV1);
        bytes memory sig = _sign(p);

        MetacognitiveGate.GateDecision memory d =
            gate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V1);

        assertFalse(d.approved);
        assertEq(d.status, ReasonCodes.REJECTED_FALSIFIED_METRICS);
        assertEq(modelRegistry.activeModelId(), bytes32(0));
        assertEq(modelRegistry.resolve(modelV1Id), address(0));
        assertEq(gate.activeModelHash(), initialHash);
    }

    /// 5. Seam test: promoção atômica no `ModelRegistry` usando `SolidityL2NormVerifier` de produção.
    function test_seam_promote_with_solidity_l2_norm_verifier() public {
        SolidityL2NormVerifier prodL2 = new SolidityL2NormVerifier();
        ModelRegistry prodRegistry = new ModelRegistry();

        bytes memory wb = prodL2.packScalar(0);
        bytes memory wa = prodL2.packScalar(1_000_000);
        bytes32 hBefore = keccak256(wb);
        bytes32 hAfter = keccak256(wa);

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

        MetacognitiveGate prodGate = new MetacognitiveGate(
            verifier, prodL2, prodRegistry, policy, scopes, signers, hBefore, DAODAO_ADDR, AGENTS_DAO_ADDR
        );
        vm.prank(DAODAO_ADDR);
        prodGate.setModelVersionRegistry(IModelVersionPromoter(address(prodRegistry)));
        vm.prank(AGENTS_DAO_ADDR);
        prodGate.setModelVersionRegistry(IModelVersionPromoter(address(prodRegistry)));
        prodRegistry.setGateAdapter(address(prodGate));

        bytes32 modelId = prodRegistry.computeModelId(MODEL_NAME, MODEL_V1);
        bytes32 propId = keccak256("prop-seam-solidity-l2");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelId,
            newModelAddress: address(modelV1),
            modelHashBefore: hBefore,
            modelHashAfter: hAfter,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: wb,
            weightsAfterPacked: wa
        });

        uint64 expiresAt = uint64(block.timestamp + 1 days);
        vm.prank(DAODAO_ADDR);
        prodGate.approveMandateByDaoDao(propId, modelId, hAfter, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        prodGate.approveMandateByAgentsDao(propId, modelId, hAfter, expiresAt);

        bytes32 digest = prodGate.computeProposalDigest(p);
        bytes memory sig =
            abi.encodePacked(keccak256(abi.encodePacked("R", digest)), keccak256(abi.encodePacked("S", digest)));
        verifier.registerValidSignature(digest, sig, TRAINER_PUBKEY);

        MetacognitiveGate.GateDecision memory d =
            prodGate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V1);
        assertTrue(d.approved);
        assertEq(d.recomputedDeltaNorm, 1_000_000);
        assertEq(prodRegistry.activeVersion(MODEL_NAME), MODEL_V1);
    }
}
