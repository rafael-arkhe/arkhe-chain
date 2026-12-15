// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IEd25519Verifier} from "@agievm/IEd25519Verifier.sol";
import {IModelVersionPromoter, ITransitionProofVerifier, MetacognitiveGate} from "@agievm/MetacognitiveGate.sol";
import {MockChatModel} from "@agievm/MockChatModel.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {ModelVersionRegistry} from "@agi-n1/ModelVersionRegistry.sol";

contract MockTransitionProofAgiN1 is ITransitionProofVerifier {
    function verifyTransitionProof(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        uint256 recomputedDeltaNorm,
        uint256 budgetRatio,
        uint256 forgettingEstimate,
        bytes calldata proof
    ) external pure override returns (bool valid, bytes32 reasonCode) {
        bytes32 expected = keccak256(
            abi.encode(modelHashBefore, modelHashAfter, recomputedDeltaNorm, budgetRatio, forgettingEstimate)
        );
        if (proof.length != 32 || keccak256(proof) != keccak256(abi.encodePacked(expected))) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return (true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
    }
}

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
/// @notice Falsificadores de promoção atômica entre ModelRegistry e ModelVersionRegistry via
///         MetacognitiveGate com mandato dual-DAO e bloqueio de promote() direto por EOA admin.
contract ModelVersionRegistryMandatePromoteTest is Test {
    bytes private constant TRAINER_PUBKEY = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    address private constant DAODAO_ADDR = address(0xDA01);
    address private constant AGENTS_DAO_ADDR = address(0xDA02);

    bytes32 private constant INITIAL_HASH = keccak256("weights-n1-v0");
    bytes32 private constant HASH_V1 = keccak256("weights-n1-v1");
    bytes32 private constant HASH_V2 = keccak256("weights-n1-v2");

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_V1 = "1.0.0";
    string private constant MODEL_V2 = "2.0.0";

    MockEd25519AgiN1 private verifier;
    MockTransitionProofAgiN1 private proofVerifier;
    ModelRegistry private modelRegistry;
    ModelVersionRegistry private versionRegistry;
    MetacognitiveGate private gate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;

    function setUp() public {
        vm.warp(1_765_600_000);
        verifier = new MockEd25519AgiN1();
        proofVerifier = new MockTransitionProofAgiN1();
        modelRegistry = new ModelRegistry();
        versionRegistry = new ModelVersionRegistry(modelRegistry);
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
            verifier, proofVerifier, modelRegistry, policy, scopes, signers, INITIAL_HASH, DAODAO_ADDR, AGENTS_DAO_ADDR
        );
        vm.prank(DAODAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(versionRegistry)));
        vm.prank(AGENTS_DAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(versionRegistry)));

        modelRegistry.setGateAdapter(address(gate));
        versionRegistry.setMetacognitiveGate(address(gate));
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

    /// 1. Falsificador de promoção atômica: mandato dual-DAO registra em ModelRegistry e promove
    ///    a versão exata em ModelVersionRegistry em uma única transação.
    function test_dual_dao_mandate_registers_and_promotes_atomically() public {
        bytes32 modelV1Id = versionRegistry.computeModelId(MODEL_NAME, MODEL_V1);
        bytes32 propId = keccak256("prop-atomic-v1");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelV1Id,
            newModelAddress: address(modelV1),
            modelHashBefore: INITIAL_HASH,
            modelHashAfter: HASH_V1,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            transitionProof: abi.encodePacked(
                keccak256(abi.encode(INITIAL_HASH, HASH_V1, uint256(1_000_000), uint256(200_000), uint256(10_000)))
            )
        });

        _issueDualMandate(propId, modelV1Id, HASH_V1);
        bytes memory sig = _sign(p);

        MetacognitiveGate.GateDecision memory d =
            gate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V1);

        assertTrue(d.approved);
        assertEq(d.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);

        // ModelRegistry atualizado atomicamente.
        assertEq(modelRegistry.activeModelId(), modelV1Id);
        assertEq(modelRegistry.resolve(modelV1Id), address(modelV1));

        // ModelVersionRegistry atualizado atomicamente com a versão exata promovida.
        assertEq(versionRegistry.activeVersionOf(MODEL_NAME), MODEL_V1);
        (address resolvedAddr, string memory exactVersion, bool promoted) =
            versionRegistry.resolve(MODEL_NAME, MODEL_V1);
        assertEq(resolvedAddr, address(modelV1));
        assertEq(exactVersion, MODEL_V1);
        assertTrue(promoted);
    }

    /// 2. Falsificador de rollback atômico: se ModelVersionRegistry reverter (ex.: versão não pinada
    ///    quando requirePinBeforePromote == true), ModelRegistry e MetacognitiveGate também revertem.
    function test_revert_in_version_registry_rolls_back_model_registry_completely() public {
        versionRegistry.setRequirePinBeforePromote(true);

        bytes32 modelV2Id = versionRegistry.computeModelId(MODEL_NAME, MODEL_V2);
        bytes32 propId = keccak256("prop-atomic-unpinned-revert");

        MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
            proposalId: propId,
            newModelId: modelV2Id,
            newModelAddress: address(modelV2),
            modelHashBefore: INITIAL_HASH,
            modelHashAfter: HASH_V2,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 200_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            transitionProof: abi.encodePacked(
                keccak256(abi.encode(INITIAL_HASH, HASH_V2, uint256(1_000_000), uint256(200_000), uint256(10_000)))
            )
        });

        _issueDualMandate(propId, modelV2Id, HASH_V2);
        bytes memory sig = _sign(p);

        vm.expectRevert(
            abi.encodeWithSelector(ModelVersionRegistry.ModelVersionNotPinned.selector, MODEL_NAME, MODEL_V2)
        );
        gate.evaluateAndRegisterWithPromotion(p, sig, TRAINER_PUBKEY, MODEL_NAME, MODEL_V2);

        // Nenhum dos dois registros nem o gate sofreram alteração de estado.
        assertEq(modelRegistry.activeModelId(), bytes32(0));
        assertEq(modelRegistry.resolve(modelV2Id), address(0));
        assertEq(versionRegistry.activeVersionOf(MODEL_NAME), "");
        assertEq(gate.activeModelHash(), INITIAL_HASH);
        assertFalse(gate.consumedProposalIds(propId));
    }

    /// 3. Falsificador de promoção não autorizada: chamada direta a ModelVersionRegistry.promote
    ///    pelo EOA admin sem transação verificada do MetacognitiveGate reverte com Unauthorized.
    function test_direct_admin_eoa_promote_reverts_with_unauthorized() public {
        // Mesmo o admin/deployer do ModelVersionRegistry não pode chamar promote() diretamente.
        assertEq(versionRegistry.admin(), address(this));

        vm.expectRevert(ModelVersionRegistry.Unauthorized.selector);
        versionRegistry.promote(MODEL_NAME, MODEL_V1);

        // Qualquer outro EOA também reverte com Unauthorized.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelVersionRegistry.Unauthorized.selector);
        versionRegistry.promote(MODEL_NAME, MODEL_V1);

        // registerAndPromote direto pelo admin também reverte com Unauthorized.
        vm.expectRevert(ModelVersionRegistry.Unauthorized.selector);
        versionRegistry.registerAndPromote(MODEL_NAME, MODEL_V1, address(modelV1));
    }
}
