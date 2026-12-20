// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IModelVersionPromotionTarget} from "../src/IModelVersionPromotionTarget.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

/// @title ModelRegistryPreregTest
/// @notice Valida a exigência fail-closed de `preregHash` imutável e append-only no registro
///         de modelos (`registerModel`, `registerModelWithScheme`, `registerVersion`,
///         `registerModelVersion` e `registerModelVersionWithScheme`) em `ModelRegistry.sol`.
contract ModelRegistryPreregTest is Test {
    bytes32 private constant PREREG_HASH_V1 = keccak256("arkhe-acal-prereg-protocol-v1");
    bytes32 private constant PREREG_HASH_V2 = keccak256("arkhe-acal-prereg-protocol-v2");
    bytes32 private constant PREREG_HASH_OVERWRITE = keccak256("arkhe-acal-prereg-protocol-overwrite");

    ModelRegistry private registry;
    MockChatModel private modelV1;
    MockChatModel private modelV2;

    function setUp() public {
        registry = new ModelRegistry();
        modelV1 = new MockChatModel("arkhe-prereg-v1", bytes("reply-v1"), keccak256("salt-prereg-v1"));
        modelV2 = new MockChatModel("arkhe-prereg-v2", bytes("reply-v2"), keccak256("salt-prereg-v2"));
        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, false);
    }

    function testRevertsRegisterModelWithoutPreregCommitment() public {
        // 1. Rotas de bootstrap (antes do gateAdapter) revertem fail-closed quando preregHash == bytes32(0).
        vm.expectRevert(IModelVersionPromotionTarget.InvalidPreregCommitment.selector);
        registry.registerModelVersion("arkhe-prereg", "1.0.0", address(modelV1), bytes32(0));

        vm.expectRevert(IModelVersionPromotionTarget.InvalidPreregCommitment.selector);
        registry.registerModelVersionWithScheme(
            "arkhe-prereg", "1.0.0", address(modelV1), ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, bytes32(0)
        );

        bytes32 v1Id = registry.computeModelId("arkhe-prereg", "1.0.0");
        assertEq(registry.resolve(v1Id), address(0));
        assertEq(registry.modelPreregHash(v1Id), bytes32(0));

        // 2. Registro de versão com preregHash válido armazena de forma append-only e emite ModelPreregCommitmentBound.
        vm.expectEmit(true, true, false, true, address(registry));
        emit IModelVersionPromotionTarget.ModelPreregCommitmentBound(v1Id, PREREG_HASH_V1);
        bytes32 registeredV1 = registry.registerModelVersion("arkhe-prereg", "1.0.0", address(modelV1), PREREG_HASH_V1);
        assertEq(registeredV1, v1Id);
        assertEq(registry.resolve(v1Id), address(modelV1));
        assertEq(registry.modelPreregHash(v1Id), PREREG_HASH_V1);

        // 3. Tentativa de sobrescrever preregHash já vinculado reverte e preserva o hash original.
        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.ModelPreregCommitmentAlreadyBound.selector, v1Id)
        );
        registry.registerModelVersion("arkhe-prereg", "1.0.0", address(modelV1), PREREG_HASH_OVERWRITE);
        assertEq(registry.modelPreregHash(v1Id), PREREG_HASH_V1);

        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.ModelPreregCommitmentAlreadyBound.selector, v1Id)
        );
        registry.registerModelVersionWithScheme(
            "arkhe-prereg", "1.0.0", address(modelV1), ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, PREREG_HASH_OVERWRITE
        );
        assertEq(registry.modelPreregHash(v1Id), PREREG_HASH_V1);

        // 4. Rotas via gateAdapter revertem fail-closed quando preregHash == bytes32(0).
        registry.setGateAdapter(address(this));

        bytes32 v2Id = keccak256("arkhe-prereg-model-v2");
        vm.expectRevert(IModelVersionPromotionTarget.InvalidPreregCommitment.selector);
        registry.registerModel(v2Id, address(modelV2), bytes32(0));

        vm.expectRevert(IModelVersionPromotionTarget.InvalidPreregCommitment.selector);
        registry.registerModelWithScheme(v2Id, address(modelV2), ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, bytes32(0));

        vm.expectRevert(IModelVersionPromotionTarget.InvalidPreregCommitment.selector);
        registry.registerVersion(v2Id, address(modelV2), bytes32(0));

        assertEq(registry.resolve(v2Id), address(0));
        assertEq(registry.modelPreregHash(v2Id), bytes32(0));

        // 5. registerModel com preregHash válido vincula imutavelmente e impede qualquer sobrescrita posterior.
        vm.expectEmit(true, true, false, true, address(registry));
        emit IModelVersionPromotionTarget.ModelPreregCommitmentBound(v2Id, PREREG_HASH_V2);
        registry.registerModel(v2Id, address(modelV2), PREREG_HASH_V2);

        assertEq(registry.resolve(v2Id), address(modelV2));
        assertEq(registry.activeModelId(), v2Id);
        assertEq(registry.modelPreregHash(v2Id), PREREG_HASH_V2);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAlreadyRegistered.selector, v2Id));
        registry.registerModel(v2Id, address(modelV2), PREREG_HASH_OVERWRITE);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAlreadyRegistered.selector, v2Id));
        registry.registerVersion(v2Id, address(modelV2), PREREG_HASH_OVERWRITE);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAlreadyRegistered.selector, v2Id));
        registry.registerModelWithScheme(
            v2Id, address(modelV2), ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, PREREG_HASH_OVERWRITE
        );

        assertEq(registry.modelPreregHash(v2Id), PREREG_HASH_V2);
    }

    function testRegisterModelVersionIdempotentWithSamePreregHash() public {
        bytes32 firstId = registry.registerModelVersion("arkhe-idemp", "1.0.0", address(modelV1), PREREG_HASH_V1);
        bytes32 secondId = registry.registerModelVersion("arkhe-idemp", "1.0.0", address(modelV1), PREREG_HASH_V1);

        assertEq(firstId, secondId);
        assertEq(registry.modelPreregHash(firstId), PREREG_HASH_V1);
        assertEq(registry.versionHistoryCount("arkhe-idemp"), 1);
    }

    function testPreRegisteredBootstrapModelBindsPreregHashOnceAppendOnly() public {
        bytes32 preRegId = registry.computeModelId("arkhe-bootstrap", "1.0.0");
        registry.setModel(preRegId, address(modelV1));
        assertEq(registry.modelPreregHash(preRegId), bytes32(0));

        vm.expectEmit(true, true, false, true, address(registry));
        emit IModelVersionPromotionTarget.ModelPreregCommitmentBound(preRegId, PREREG_HASH_V1);
        registry.registerModelVersion("arkhe-bootstrap", "1.0.0", address(modelV1), PREREG_HASH_V1);
        assertEq(registry.modelPreregHash(preRegId), PREREG_HASH_V1);

        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.ModelPreregCommitmentAlreadyBound.selector, preRegId)
        );
        registry.registerModelVersion("arkhe-bootstrap", "1.0.0", address(modelV1), PREREG_HASH_OVERWRITE);
        assertEq(registry.modelPreregHash(preRegId), PREREG_HASH_V1);
    }
}
