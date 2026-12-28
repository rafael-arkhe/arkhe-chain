// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Vm} from "forge-std/Vm.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IModelVersionPromotionTarget} from "../src/IModelVersionPromotionTarget.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

/// @title ModelRegistryVersionLockTest
/// @notice Testes de regressão para o travamento de `registerModelVersion` / `registerModelVersionWithScheme`
///         ao bootstrap pré-gate, preservação de `activeModelId` em registros sem promoção,
///         vinculação imutável de esquema de prova em `bindModelProofScheme` e imposição no `ActionGate`.
contract ModelRegistryVersionLockTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    bytes32 private constant GATE_VERSION = keccak256("agievm-version-lock-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-version-lock");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-version-lock-001");
    bytes32 private constant PREREG_HASH = keccak256("prereg-version-lock-v1");
    bytes private constant PROMPT = bytes("executar inferencia verificada");
    bytes32 private constant ACTIVE_MODEL_UPDATED_TOPIC = keccak256("ActiveModelUpdated(bytes32,bytes32,address)");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private sigVerifier;
    ModelRegistry private registry;
    ActionGate private gate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;
    MockChatModel private modelV3;
    address private signer;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        sigVerifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        gate = new ActionGate(safetyPlane, sigVerifier, registry, GATE_VERSION, POLICY_ID);

        modelV1 = new MockChatModel("arkhe-v1", bytes("reply-v1"), keccak256("salt-v1"));
        modelV2 = new MockChatModel("arkhe-v2", bytes("reply-v2"), keccak256("salt-v2"));
        modelV3 = new MockChatModel("arkhe-v3", bytes("reply-v3"), keccak256("salt-v3"));

        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, true);
        registry.registerProofScheme(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, false);
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        view
        returns (bytes memory sig, bytes memory pubkey)
    {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
        pubkey = abi.encodePacked(signer);
    }

    function _countActiveModelUpdated(Vm.Log[] memory logs) internal pure returns (uint256 count) {
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == ACTIVE_MODEL_UPDATED_TOPIC) {
                count++;
            }
        }
    }

    function test_register_model_version_does_not_mutate_active_model_id_or_emit_active_updated() public {
        bytes32 initialModelId = keccak256("bootstrap-initial-active");
        registry.setModel(initialModelId, address(modelV1));
        assertEq(registry.activeModelId(), initialModelId);

        vm.recordLogs();
        bytes32 v2Id = registry.registerModelVersion("arkhe-core", "2.0.0", address(modelV2), PREREG_HASH);
        Vm.Log[] memory logsV2 = vm.getRecordedLogs();

        assertEq(registry.activeModelId(), initialModelId);
        assertEq(registry.resolve(v2Id), address(modelV2));
        assertEq(_countActiveModelUpdated(logsV2), 0);

        vm.recordLogs();
        bytes32 v3Id = registry.registerModelVersionWithScheme(
            "arkhe-core", "3.0.0", address(modelV3), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, PREREG_HASH
        );
        Vm.Log[] memory logsV3 = vm.getRecordedLogs();

        assertEq(registry.activeModelId(), initialModelId);
        assertEq(registry.resolve(v3Id), address(modelV3));
        assertEq(registry.proofSchemeOf(v3Id), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertEq(
            registry.getVersionRecord("arkhe-core", "3.0.0").proofSchemeId,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );
        assertEq(_countActiveModelUpdated(logsV3), 0);

        // Promoção via gateAdapter atualiza activeModelId e emite ActiveModelUpdated.
        registry.setGateAdapter(address(this));

        vm.recordLogs();
        registry.promote("arkhe-core", "3.0.0");
        Vm.Log[] memory logsPromote = vm.getRecordedLogs();
        assertEq(registry.activeModelId(), v3Id);
        assertEq(_countActiveModelUpdated(logsPromote), 1);

        vm.recordLogs();
        bytes32 v4Id = registry.registerAndPromote("arkhe-core", "4.0.0", address(modelV1));
        Vm.Log[] memory logsRegPromote = vm.getRecordedLogs();
        assertEq(registry.activeModelId(), v4Id);
        assertEq(_countActiveModelUpdated(logsRegPromote), 1);
    }

    function test_register_model_version_is_idempotent_before_gate_and_never_overwrites() public {
        bytes32 firstId = registry.registerModelVersion("arkhe-idemp", "1.0.0", address(modelV1), PREREG_HASH);
        bytes32 secondId = registry.registerModelVersion("arkhe-idemp", "1.0.0", address(modelV1), PREREG_HASH);

        assertEq(firstId, secondId);
        assertEq(registry.resolve(firstId), address(modelV1));
        assertEq(registry.versionHistoryCount("arkhe-idemp"), 1);
        assertEq(registry.activeModelId(), bytes32(0));
    }

    function test_register_model_version_reverts_on_address_mismatch() public {
        // 1. Re-registro via registerModelVersion com endereço divergente reverte com ModelAddressMismatch.
        bytes32 v1Id = registry.registerModelVersion("arkhe-mismatch", "1.0.0", address(modelV1), PREREG_HASH);
        vm.expectRevert(
            abi.encodeWithSelector(
                ModelRegistry.ModelAddressMismatch.selector, v1Id, address(modelV1), address(modelV2)
            )
        );
        registry.registerModelVersion("arkhe-mismatch", "1.0.0", address(modelV2), PREREG_HASH);

        // 2. Modelo pré-registrado via setModel rejeita registerModelVersion e registerModelVersionWithScheme
        //    com endereço divergente antes de mutar _modelProofSchemes ou _versionRecords.
        bytes32 preRegId = registry.computeModelId("arkhe-prereg", "1.0.0");
        registry.setModel(preRegId, address(modelV1));

        vm.expectRevert(
            abi.encodeWithSelector(
                ModelRegistry.ModelAddressMismatch.selector, preRegId, address(modelV1), address(modelV2)
            )
        );
        registry.registerModelVersion("arkhe-prereg", "1.0.0", address(modelV2), PREREG_HASH);
        assertFalse(registry.getVersionRecord("arkhe-prereg", "1.0.0").registered);

        vm.expectRevert(
            abi.encodeWithSelector(
                ModelRegistry.ModelAddressMismatch.selector, preRegId, address(modelV1), address(modelV2)
            )
        );
        registry.registerModelVersionWithScheme(
            "arkhe-prereg", "1.0.0", address(modelV2), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, PREREG_HASH
        );
        assertEq(registry.proofSchemeOf(preRegId), bytes32(0));
        assertFalse(registry.getVersionRecord("arkhe-prereg", "1.0.0").registered);

        // 3. Chamada com o endereço canônico conclui e emite ModelVersionRegistered com _models[modelId].
        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionRegistered(preRegId, "arkhe-prereg", "1.0.0", address(modelV1));
        bytes32 resolvedId = registry.registerModelVersionWithScheme(
            "arkhe-prereg", "1.0.0", address(modelV1), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, PREREG_HASH
        );
        assertEq(resolvedId, preRegId);
        assertEq(registry.resolve(preRegId), address(modelV1));
        assertEq(registry.proofSchemeOf(preRegId), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertTrue(registry.getVersionRecord("arkhe-prereg", "1.0.0").registered);
    }

    function test_record_and_promote_reverts_on_address_mismatch() public {
        bytes32 v1Id = registry.computeModelId("arkhe-promote", "1.0.0");
        registry.setModel(v1Id, address(modelV1));
        registry.setRequirePinBeforePromote(true);
        registry.setGateAdapter(address(this));

        // registerAndPromote com endereço divergente reverte antes de alterar estado.
        vm.expectRevert(
            abi.encodeWithSelector(
                ModelRegistry.ModelAddressMismatch.selector, v1Id, address(modelV1), address(modelV2)
            )
        );
        registry.registerAndPromote("arkhe-promote", "1.0.0", address(modelV2));
        assertFalse(registry.getVersionRecord("arkhe-promote", "1.0.0").registered);
        assertFalse(registry.isPinned("arkhe-promote", "1.0.0"));

        // recordAndPromoteFromBridge com endereço divergente também reverte com ModelAddressMismatch.
        vm.expectRevert(
            abi.encodeWithSelector(
                ModelRegistry.ModelAddressMismatch.selector, v1Id, address(modelV1), address(modelV2)
            )
        );
        registry.recordAndPromoteFromBridge("arkhe-promote", "1.0.0", address(modelV2), true);
        assertFalse(registry.getVersionRecord("arkhe-promote", "1.0.0").registered);
        assertFalse(registry.isPinned("arkhe-promote", "1.0.0"));

        // Com o endereço canônico e requirePinBeforePromote ativo, registerAndPromote aplica pin atômico
        // e emite exclusivamente o endereço canônico em todos os eventos.
        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionRegistered(v1Id, "arkhe-promote", "1.0.0", address(modelV1));
        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionPinned(v1Id, "arkhe-promote", "1.0.0", address(modelV1));
        vm.expectEmit(true, true, true, true, address(registry));
        emit ModelRegistry.ActiveModelUpdated(v1Id, v1Id, address(modelV1));
        vm.expectEmit(true, true, false, true, address(registry));
        emit ModelRegistry.ModelVersionPromoted(v1Id, "arkhe-promote", "1.0.0", address(modelV1));

        bytes32 promotedV1 = registry.registerAndPromote("arkhe-promote", "1.0.0", address(modelV1));
        assertEq(promotedV1, v1Id);
        assertTrue(registry.isPinned("arkhe-promote", "1.0.0"));
        assertEq(registry.activeModelId(), v1Id);

        // Promoção subsequente remove o pin anterior e pina a nova versão atomicamente.
        bytes32 v2Id = registry.registerAndPromote("arkhe-promote", "2.0.0", address(modelV2));
        assertFalse(registry.isPinned("arkhe-promote", "1.0.0"));
        assertTrue(registry.isPinned("arkhe-promote", "2.0.0"));
        assertEq(registry.pinnedVersion("arkhe-promote"), "2.0.0");
        assertEq(registry.activeModelId(), v2Id);
    }

    function test_register_model_version_with_scheme_validates_scheme_and_enforces_action_gate_checks() public {
        // Esquema zero deve reverter com InvalidProofSchemeId.
        vm.expectRevert(ModelRegistry.InvalidProofSchemeId.selector);
        registry.registerModelVersionWithScheme("arkhe-zk", "1.0.0", address(modelV1), bytes32(0), PREREG_HASH);

        // Esquema não registrado deve reverter com ProofSchemeNotActive.
        bytes32 unknownScheme = keccak256("UNKNOWN_SCHEME");
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ProofSchemeNotActive.selector, unknownScheme));
        registry.registerModelVersionWithScheme("arkhe-zk", "1.0.0", address(modelV1), unknownScheme, PREREG_HASH);

        // Registra versão com BN254+TEE obrigatório.
        bytes32 teeModelId = registry.registerModelVersionWithScheme(
            "arkhe-zk", "1.0.0", address(modelV1), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, PREREG_HASH
        );
        assertEq(registry.proofSchemeOf(teeModelId), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertEq(
            registry.getVersionRecord("arkhe-zk", "1.0.0").proofSchemeId, ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );

        // Chamada no ActionGate sem prova duplo fator / TEE deve falhar com REJECTED_MISSING_TEE_ATTESTATION.
        (bytes memory sig1, bytes memory pubkey) = _signAction(PROPOSAL_HASH, teeModelId, 1, PROMPT);
        ActionGate.GateResult memory resNoTee = gate.executeAction(
            PROPOSAL_HASH,
            teeModelId,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resNoTee.approved);
        assertEq(resNoTee.reasonCode, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);

        // Depreciação do esquema bloqueia novos registros com esse esquema e rejeita novas ações no ActionGate.
        registry.deprecateProofScheme(ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);

        vm.expectRevert(
            abi.encodeWithSelector(
                ModelRegistry.ProofSchemeNotActive.selector, ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
            )
        );
        registry.registerModelVersionWithScheme(
            "arkhe-zk", "1.1.0", address(modelV2), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, PREREG_HASH
        );

        ActionGate.GateResult memory resDeprecated = gate.executeAction(
            PROPOSAL_HASH,
            teeModelId,
            1,
            PROMPT,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resDeprecated.approved);
        assertEq(resDeprecated.reasonCode, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
    }

    function test_bind_model_proof_scheme_rejects_overwrites() public {
        // 1. Modelo registrado sem esquema pode ser vinculado uma única vez.
        bytes32 v1Id = registry.registerModelVersion("arkhe-bind", "1.0.0", address(modelV1), PREREG_HASH);
        registry.bindModelProofScheme(v1Id, ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertEq(registry.proofSchemeOf(v1Id), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
        assertEq(
            registry.getVersionRecord("arkhe-bind", "1.0.0").proofSchemeId,
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        );

        // Tentativa de sobrescrever com outro esquema (ou mesmo esquema) deve reverter com ModelProofSchemeAlreadyBound.
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelProofSchemeAlreadyBound.selector, v1Id));
        registry.bindModelProofScheme(v1Id, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelProofSchemeAlreadyBound.selector, v1Id));
        registry.bindModelProofScheme(v1Id, ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);

        // 2. Modelo registrado via registerModelVersionWithScheme já possui esquema imutável.
        bytes32 v2Id = registry.registerModelVersionWithScheme(
            "arkhe-bind", "2.0.0", address(modelV2), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, PREREG_HASH
        );
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelProofSchemeAlreadyBound.selector, v2Id));
        registry.bindModelProofScheme(v2Id, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
    }

    function test_promote_reverts_when_assurance_bundle_hash_is_zero() public {
        bytes32 v1Id = registry.registerModelVersion("arkhe-assurance", "1.0.0", address(modelV1), PREREG_HASH);
        bytes32 weightsHash = keccak256("weights-arkhe-assurance-1.0.0");
        bytes32 wrongWeightsHash = keccak256("weights-arkhe-assurance-mismatch");
        bytes32 assuranceBundleHash = keccak256("f6-assurance-bundle-arkhe-1.0.0");
        bytes32 otherAssuranceHash = keccak256("f6-assurance-bundle-arkhe-overwrite");

        // Vincula o weightsHash canônico e proveniência/integridade OW-G1 antes da promoção.
        registry.bindModelWeightsHash(v1Id, weightsHash);
        registry.bindOpenWeightBundleSpec(
            v1Id,
            keccak256("provenance-arkhe-assurance-1.0.0"),
            weightsHash,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            false
        );

        // Governança rejeita bindModelAssuranceBundleHash com hash zero.
        vm.expectRevert(ModelRegistry.InvalidAssuranceBundleHash.selector);
        registry.bindModelAssuranceBundleHash(v1Id, weightsHash, bytes32(0));

        // Governança rejeita bindModelAssuranceBundleHash com weightsHash divergente.
        vm.expectRevert(
            abi.encodeWithSelector(ModelRegistry.ModelWeightsHashMismatch.selector, v1Id, weightsHash, wrongWeightsHash)
        );
        registry.bindModelAssuranceBundleHash(v1Id, wrongWeightsHash, assuranceBundleHash);

        registry.setRequireAssuranceBundleBeforePromote(true);
        registry.setGateAdapter(address(this));

        // 1. promoteWithAssurance com assuranceBundleHash == bytes32(0) reverte fail-closed.
        vm.expectRevert(ModelRegistry.InvalidAssuranceBundleHash.selector);
        registry.promoteWithAssurance("arkhe-assurance", "1.0.0", weightsHash, bytes32(0));
        assertEq(registry.activeModelId(), bytes32(0));
        assertFalse(registry.getVersionRecord("arkhe-assurance", "1.0.0").promoted);

        // 2. promote() com requireAssuranceBundleBeforePromote ativo reverte quando hash está ausente (bytes32(0)).
        vm.expectRevert(ModelRegistry.InvalidAssuranceBundleHash.selector);
        registry.promote("arkhe-assurance", "1.0.0");
        assertEq(registry.activeModelId(), bytes32(0));

        // 3. promoteWithAssurance com weightsHash divergente reverte com ModelWeightsHashMismatch.
        vm.expectRevert(
            abi.encodeWithSelector(ModelRegistry.ModelWeightsHashMismatch.selector, v1Id, weightsHash, wrongWeightsHash)
        );
        registry.promoteWithAssurance("arkhe-assurance", "1.0.0", wrongWeightsHash, assuranceBundleHash);

        // 4. promoteWithAssurance com (modelId, weightsHash, assuranceBundleHash) válidos vincula append-only e promove.
        vm.expectEmit(true, true, true, true, address(registry));
        emit IModelVersionPromotionTarget.ModelAssuranceBundleHashBound(v1Id, weightsHash, assuranceBundleHash);
        registry.promoteWithAssurance("arkhe-assurance", "1.0.0", weightsHash, assuranceBundleHash);

        assertEq(registry.activeModelId(), v1Id);
        assertEq(registry.modelAssuranceBundleHash(v1Id), assuranceBundleHash);
        assertEq(registry.assuranceBundleHashFor(v1Id, weightsHash), assuranceBundleHash);
        assertEq(registry.assuranceBundleHashFor(v1Id, wrongWeightsHash), bytes32(0));
        assertTrue(registry.getVersionRecord("arkhe-assurance", "1.0.0").promoted);

        // 5. Mapeamento append-only bloqueia sobrescrita de assuranceBundleHash por outro hash.
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAssuranceBundleHashAlreadyBound.selector, v1Id));
        registry.bindModelAssuranceBundleHash(v1Id, weightsHash, otherAssuranceHash);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAssuranceBundleHashAlreadyBound.selector, v1Id));
        registry.promoteWithAssurance("arkhe-assurance", "1.0.0", weightsHash, otherAssuranceHash);

        // 6. Após vinculação via governança, promote() padrão também passa com requireAssuranceBundleBeforePromote ativo.
        bytes32 v2Id = registry.computeModelId("arkhe-assurance", "2.0.0");
        registry.registerModel(v2Id, address(modelV2), PREREG_HASH);
        registry.bindModelWeightsHash(v2Id, wrongWeightsHash);
        registry.bindModelAssuranceBundleHash(v2Id, wrongWeightsHash, otherAssuranceHash);
        assertEq(registry.modelAssuranceBundleHash(v2Id), otherAssuranceHash);
        assertEq(registry.assuranceBundleHashFor(v2Id, wrongWeightsHash), otherAssuranceHash);
    }

    function test_promote_reverts_when_expressivity_class_unspecified_or_digest_zero() public {
        bytes32 v1Id = registry.registerModelVersion("arkhe-expr", "1.0.0", address(modelV1), PREREG_HASH);
        bytes32 archDigestV1 = keccak256("arch-g1-g2-nc1-arkhe-expr-1.0.0");
        bytes32 archDigestV2 = keccak256("arch-g1-g2-out-of-class-arkhe-expr-2.0.0");
        bytes32 otherDigest = keccak256("arch-g1-g2-overwrite-attempt");

        // 1. Governança rejeita bindModelExpressivity com UNSPECIFIED ou digest zero.
        vm.expectRevert(ModelRegistry.InvalidExpressivityClass.selector);
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.UNSPECIFIED, archDigestV1);

        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.NC1, bytes32(0));

        // 2. Registro bootstrap com expressividade rejeita UNSPECIFIED ou digest zero fail-closed.
        vm.expectRevert(ModelRegistry.InvalidExpressivityClass.selector);
        registry.registerModelVersionWithExpressivity(
            "arkhe-expr",
            "1.1.0",
            address(modelV2),
            PREREG_HASH,
            ModelRegistry.ExpressivityClass.UNSPECIFIED,
            archDigestV1
        );

        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.registerModelVersionWithExpressivity(
            "arkhe-expr", "1.1.0", address(modelV2), PREREG_HASH, ModelRegistry.ExpressivityClass.TC0, bytes32(0)
        );

        registry.setRequireExpressivityBeforePromote(true);
        registry.setGateAdapter(address(this));

        // 3. promoteWithExpressivity reverte fail-closed se ExpressivityClass.UNSPECIFIED ou digest zero.
        vm.expectRevert(ModelRegistry.InvalidExpressivityClass.selector);
        registry.promoteWithExpressivity(
            "arkhe-expr", "1.0.0", ModelRegistry.ExpressivityClass.UNSPECIFIED, archDigestV1
        );
        assertEq(registry.activeModelId(), bytes32(0));
        assertFalse(registry.getVersionRecord("arkhe-expr", "1.0.0").promoted);

        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.promoteWithExpressivity("arkhe-expr", "1.0.0", ModelRegistry.ExpressivityClass.NC1, bytes32(0));
        assertEq(registry.activeModelId(), bytes32(0));
        assertFalse(registry.getVersionRecord("arkhe-expr", "1.0.0").promoted);

        // 4. promote() padrão com requireExpressivityBeforePromote ativo reverte quando não vinculado.
        vm.expectRevert(ModelRegistry.InvalidExpressivityClass.selector);
        registry.promote("arkhe-expr", "1.0.0");
        assertEq(registry.activeModelId(), bytes32(0));

        // 5. promoteWithExpressivity com classe válida e digest não-nulo vincula append-only e promove.
        vm.expectEmit(true, true, true, true, address(registry));
        emit ModelRegistry.ModelExpressivityBound(v1Id, ModelRegistry.ExpressivityClass.NC1, archDigestV1);
        registry.promoteWithExpressivity("arkhe-expr", "1.0.0", ModelRegistry.ExpressivityClass.NC1, archDigestV1);

        assertEq(registry.activeModelId(), v1Id);
        assertEq(uint8(registry.modelExpressivityClass(v1Id)), uint8(ModelRegistry.ExpressivityClass.NC1));
        assertEq(registry.modelArchExpressivityDigest(v1Id), archDigestV1);
        assertTrue(registry.getVersionRecord("arkhe-expr", "1.0.0").promoted);

        // 6. Imutabilidade append-only bloqueia sobrescrita por outra classe ou outro digest.
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.TC0, otherDigest);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.promoteWithExpressivity(
            "arkhe-expr", "1.0.0", ModelRegistry.ExpressivityClass.OUT_OF_CLASS, otherDigest
        );

        // 7. registerModelWithExpressivity rejeita UNSPECIFIED/zero, aceita OUT_OF_CLASS e preserva resolve() histórico.
        bytes32 v2Id = registry.computeModelId("arkhe-expr", "2.0.0");
        vm.expectRevert(ModelRegistry.InvalidExpressivityClass.selector);
        registry.registerModelWithExpressivity(
            v2Id, address(modelV2), PREREG_HASH, ModelRegistry.ExpressivityClass.UNSPECIFIED, archDigestV2
        );

        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.registerModelWithExpressivity(
            v2Id, address(modelV2), PREREG_HASH, ModelRegistry.ExpressivityClass.OUT_OF_CLASS, bytes32(0)
        );

        registry.registerModelWithExpressivity(
            v2Id, address(modelV2), PREREG_HASH, ModelRegistry.ExpressivityClass.OUT_OF_CLASS, archDigestV2
        );
        assertEq(registry.activeModelId(), v2Id);
        assertEq(uint8(registry.modelExpressivityClass(v2Id)), uint8(ModelRegistry.ExpressivityClass.OUT_OF_CLASS));
        assertEq(registry.modelArchExpressivityDigest(v2Id), archDigestV2);
        // Invariante preservado: resolve() histórico de v1 permanece imutável após promoção/registro de v2.
        assertEq(registry.resolve(v1Id), address(modelV1));
        assertEq(registry.resolve(v2Id), address(modelV2));
    }

    function test_promote_reverts_when_arch_expressivity_digest_zero() public {
        bytes32 v1Id = registry.registerModelVersion("arkhe-expressivity", "1.0.0", address(modelV1), PREREG_HASH);
        bytes32 weightsHash = keccak256("weights-arkhe-expressivity-1.0.0");
        bytes32 assuranceBundleHash = keccak256("f6-assurance-bundle-expressivity-1.0.0");
        bytes32 expressivityDigest = keccak256("arch-expressivity-hybrid-explicit-state-v1");
        bytes32 otherExpressivityDigest = keccak256("arch-expressivity-overwrite-attempt-v2");
        bytes32 unregisteredModelId = keccak256("unregistered-expressivity-model");

        registry.bindModelWeightsHash(v1Id, weightsHash);
        registry.bindOpenWeightBundleSpec(
            v1Id,
            keccak256("provenance-arkhe-expressivity-1.0.0"),
            weightsHash,
            IModelVersionPromotionTarget.AgencyThreshold.GATED_EXECUTION,
            false
        );

        // Governança rejeita digest zero e modelo não registrado.
        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.bindModelArchExpressivityDigest(v1Id, bytes32(0));

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelNotRegistered.selector, unregisteredModelId));
        registry.bindModelArchExpressivityDigest(unregisteredModelId, expressivityDigest);

        vm.expectEmit(false, false, false, true, address(registry));
        emit IModelVersionPromotionTarget.RequireArchExpressivityDigestBeforePromoteUpdated(true);
        registry.setRequireArchExpressivityDigestBeforePromote(true);
        assertTrue(registry.requireArchExpressivityDigestBeforePromote());

        registry.setGateAdapter(address(this));

        // 1. promote() reverte fail-closed quando archExpressivityDigest == bytes32(0).
        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.promote("arkhe-expressivity", "1.0.0");
        assertEq(registry.activeModelId(), bytes32(0));
        assertFalse(registry.getVersionRecord("arkhe-expressivity", "1.0.0").promoted);

        // 2. promoteWithAssurance() também reverte fail-closed quando archExpressivityDigest == bytes32(0).
        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.promoteWithAssurance("arkhe-expressivity", "1.0.0", weightsHash, assuranceBundleHash);
        assertEq(registry.activeModelId(), bytes32(0));
        assertFalse(registry.getVersionRecord("arkhe-expressivity", "1.0.0").promoted);

        // 3. registerAndPromote() também reverte fail-closed quando archExpressivityDigest == bytes32(0).
        vm.expectRevert(IModelVersionPromotionTarget.InvalidArchExpressivityDigest.selector);
        registry.registerAndPromote("arkhe-expressivity", "2.0.0", address(modelV2));
        assertEq(registry.activeModelId(), bytes32(0));

        // 4. Vincular digest não-zero emite ModelArchExpressivityDigestBound e libera a promoção.
        vm.expectEmit(true, true, false, true, address(registry));
        emit IModelVersionPromotionTarget.ModelArchExpressivityDigestBound(v1Id, expressivityDigest);
        registry.bindModelArchExpressivityDigest(v1Id, expressivityDigest);
        assertEq(registry.modelArchExpressivityDigest(v1Id), expressivityDigest);

        registry.promote("arkhe-expressivity", "1.0.0");
        assertEq(registry.activeModelId(), v1Id);
        assertTrue(registry.getVersionRecord("arkhe-expressivity", "1.0.0").promoted);

        // 5. Imutabilidade append-only: sobrescrita do archExpressivityDigest reverte.
        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.ModelArchExpressivityDigestAlreadyBound.selector, v1Id)
        );
        registry.bindModelArchExpressivityDigest(v1Id, otherExpressivityDigest);

        vm.expectRevert(
            abi.encodeWithSelector(IModelVersionPromotionTarget.ModelArchExpressivityDigestAlreadyBound.selector, v1Id)
        );
        registry.bindModelArchExpressivityDigest(v1Id, expressivityDigest);
    }

    function test_bind_digest_then_bind_expressivity_same_digest_allows_promote_and_rejects_mismatch() public {
        bytes32 v1Id = registry.registerModelVersion("arkhe-expr-seq", "1.0.0", address(modelV1), PREREG_HASH);
        bytes32 v2Id = registry.registerModelVersion("arkhe-expr-seq", "2.0.0", address(modelV2), PREREG_HASH);
        bytes32 digestV1 = keccak256("arch-g1-g2-nc1-arkhe-expr-seq-1.0.0");
        bytes32 digestV2 = keccak256("arch-g1-g2-hybrid-arkhe-expr-seq-2.0.0");
        bytes32 otherDigest = keccak256("arch-g1-g2-mismatched-digest");

        // 1. Vincula apenas o digest arquitetural (estado (UNSPECIFIED, D)) e exige expressividade na promoção.
        registry.bindModelArchExpressivityDigest(v1Id, digestV1);
        registry.setRequireExpressivityBeforePromote(true);
        registry.setGateAdapter(address(this));

        assertEq(uint8(registry.modelExpressivityClass(v1Id)), uint8(ModelRegistry.ExpressivityClass.UNSPECIFIED));
        assertEq(registry.modelArchExpressivityDigest(v1Id), digestV1);

        // Enquanto a classe permanecer UNSPECIFIED, promote() continua bloqueado fail-closed.
        vm.expectRevert(ModelRegistry.InvalidExpressivityClass.selector);
        registry.promote("arkhe-expr-seq", "1.0.0");

        // 2. Divergência de digest a partir de (UNSPECIFIED, D) reverte fail-closed com ModelExpressivityAlreadyBound.
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.NC1, otherDigest);

        // 3. Transição única append-only (UNSPECIFIED, D) -> (NC1, D) com o mesmo digest sucede e libera promote().
        vm.expectEmit(true, true, true, true, address(registry));
        emit ModelRegistry.ModelExpressivityBound(v1Id, ModelRegistry.ExpressivityClass.NC1, digestV1);
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.NC1, digestV1);

        assertEq(uint8(registry.modelExpressivityClass(v1Id)), uint8(ModelRegistry.ExpressivityClass.NC1));
        assertEq(registry.modelArchExpressivityDigest(v1Id), digestV1);

        registry.promote("arkhe-expr-seq", "1.0.0");
        assertEq(registry.activeModelId(), v1Id);
        assertTrue(registry.getVersionRecord("arkhe-expr-seq", "1.0.0").promoted);

        // 4. Segunda tentativa de alterar a classe ou o digest (ou re-vincular via bindModelExpressivity) reverte.
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.TC0, digestV1);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.NC1, otherDigest);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.bindModelExpressivity(v1Id, ModelRegistry.ExpressivityClass.NC1, digestV1);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v1Id));
        registry.promoteWithExpressivity("arkhe-expr-seq", "1.0.0", ModelRegistry.ExpressivityClass.TC0, digestV1);

        // 5. Caminho promoteWithExpressivity direto a partir de (UNSPECIFIED, D2) rejeita digest divergente e sucede com D2.
        registry.bindModelArchExpressivityDigest(v2Id, digestV2);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v2Id));
        registry.promoteWithExpressivity(
            "arkhe-expr-seq", "2.0.0", ModelRegistry.ExpressivityClass.HYBRID_EXPLICIT_STATE, otherDigest
        );

        vm.expectEmit(true, true, true, true, address(registry));
        emit ModelRegistry.ModelExpressivityBound(v2Id, ModelRegistry.ExpressivityClass.HYBRID_EXPLICIT_STATE, digestV2);
        registry.promoteWithExpressivity(
            "arkhe-expr-seq", "2.0.0", ModelRegistry.ExpressivityClass.HYBRID_EXPLICIT_STATE, digestV2
        );

        assertEq(registry.activeModelId(), v2Id);
        assertEq(
            uint8(registry.modelExpressivityClass(v2Id)), uint8(ModelRegistry.ExpressivityClass.HYBRID_EXPLICIT_STATE)
        );
        assertEq(registry.modelArchExpressivityDigest(v2Id), digestV2);
        assertTrue(registry.getVersionRecord("arkhe-expr-seq", "2.0.0").promoted);

        // Invariante preservado: tentativa posterior de alteração em v2Id também reverte fail-closed.
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelExpressivityAlreadyBound.selector, v2Id));
        registry.promoteWithExpressivity("arkhe-expr-seq", "2.0.0", ModelRegistry.ExpressivityClass.NC1, digestV2);
    }
}
