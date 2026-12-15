// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {ITransitionProofVerifier, MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Uni7BridgeReceiver} from "../src/Uni7BridgeReceiver.sol";

contract MockTransitionProofForBridgeTest is ITransitionProofVerifier {
    function verifyTransitionProof(bytes32, bytes32, uint256, uint256, uint256, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32)
    {
        return (true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
    }
}

/// @notice Testes de integração Foundry para a ponte atômica `uni-7` -> EVM
///         (`Uni7BridgeReceiver` + `ModelRegistry` + `ModelVersionRegistry`)
///         e aposentadoria do `MetacognitiveGate.sol` legado.
contract Uni7BridgePromotionTest is Test {
    uint256 private constant RELAYER_PK = 0xCAFE01;
    uint256 private constant ATTACKER_PK = 0xBAD02;

    bytes32 private constant UNI7_CHAIN_ID = keccak256("uni-7");
    bytes32 private constant JUNO1_CHAIN_ID = keccak256("juno-1");
    bytes32 private constant SOURCE_GATE_HASH = keccak256("juno1metacognitivegateuni7");
    bytes32 private constant INITIAL_MODEL_HASH = keccak256("weights-v0");
    bytes32 private constant HASH_V1 = keccak256("weights-v1");
    bytes32 private constant HASH_V2 = keccak256("weights-v2");

    bytes private constant LEGACY_TRAINER_PUBKEY =
        hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    Uni7BridgeReceiver private bridge;
    MetacognitiveGate private legacyGate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;
    address private relayer;

    function setUp() public {
        vm.warp(1_765_000_000);
        relayer = vm.addr(RELAYER_PK);

        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        modelV1 = new MockChatModel("arkhe-chat-v1", bytes("reply-v1"), keccak256("salt-v1"));
        modelV2 = new MockChatModel("arkhe-chat-v2", bytes("reply-v2"), keccak256("salt-v2"));

        // Implanta e vincula primeiro o MetacognitiveGate legado para provar aposentadoria atômica.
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
        signers[0] = LEGACY_TRAINER_PUBKEY;

        MockTransitionProofForBridgeTest proofVerifier = new MockTransitionProofForBridgeTest();
        legacyGate = new MetacognitiveGate(
            verifier,
            proofVerifier,
            modelRegistry,
            policy,
            scopes,
            signers,
            INITIAL_MODEL_HASH,
            address(0xDA01),
            address(0xDA02)
        );
        modelRegistry.setGateAdapter(address(legacyGate));

        // Implanta o receptor de ponte `uni-7` e migra permanentemente o `ModelRegistry` consolidado.
        bridge = new Uni7BridgeReceiver(modelRegistry, modelRegistry, verifier, SOURCE_GATE_HASH);
        bridge.setAuthorizedRelayer(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(relayer), true);

        modelRegistry.bindUni7BridgeReceiver(address(bridge));
    }

    function _buildPayload(
        uint64 bridgeNonce,
        bytes32 proposalId,
        string memory modelVersion,
        address modelAddr,
        bytes32 hashBefore,
        bytes32 hashAfter,
        uint64 expiresAt,
        bool daodaoActive,
        bool agentsDaoActive
    ) internal view returns (Uni7BridgeReceiver.PromotionPayload memory) {
        return Uni7BridgeReceiver.PromotionPayload({
            sourceChainId: UNI7_CHAIN_ID,
            sourceContractHash: SOURCE_GATE_HASH,
            targetChainId: block.chainid,
            targetBridgeReceiver: address(bridge),
            bridgeNonce: bridgeNonce,
            proposalId: proposalId,
            modelName: "arkhe-chat",
            modelVersion: modelVersion,
            newModelAddress: modelAddr,
            modelHashBefore: hashBefore,
            modelHashAfter: hashAfter,
            proofHash: keccak256(abi.encode(proposalId, hashAfter, bridgeNonce)),
            mandateExpiresAt: expiresAt,
            daodaoMandateActive: daodaoActive,
            agentsDaoMandateActive: agentsDaoActive,
            pinVersion: true
        });
    }

    function _sign(uint256 pk, Uni7BridgeReceiver.PromotionPayload memory payload)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 msgHash = bridge.computeMessageHash(payload);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, msgHash);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Mandato válido da `uni-7` registra em `ModelRegistry` e promove em `ModelVersionRegistry` atomicamente.
    function test_valid_uni7_mandate_registers_and_promotes_atomically() public {
        Uni7BridgeReceiver.PromotionPayload memory p1 = _buildPayload(
            1,
            keccak256("prop-uni7-v1"),
            "1.0.0",
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            uint64(block.timestamp + 3_600),
            true,
            true
        );
        bytes memory sig = _sign(RELAYER_PK, p1);

        Uni7BridgeReceiver.RelayResult memory res =
            bridge.relayPromotion(p1, sig, abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1);

        bytes32 expectedId = modelRegistry.computeModelId("arkhe-chat", "1.0.0");
        assertTrue(res.promoted);
        assertEq(res.reasonCode, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assertEq(res.modelId, expectedId);

        // Verifica estado sincronizado no `ModelRegistry.sol` consolidado.
        assertEq(modelRegistry.activeModelId(), expectedId);
        assertEq(modelRegistry.resolve(expectedId), address(modelV1));
        assertEq(modelRegistry.activeVersion("arkhe-chat"), "1.0.0");
        assertEq(modelRegistry.pinnedVersion("arkhe-chat"), "1.0.0");
        (address resolvedAddr, string memory exactVer, bool pinned) =
            modelRegistry.resolveVersion("arkhe-chat", "1.0.0");
        assertEq(resolvedAddr, address(modelV1));
        assertEq(exactVer, "1.0.0");
        assertTrue(pinned);
    }

    /// 2. Chamadas diretas do admin a `ModelRegistry.promote` revertem (apenas `gateAdapter`).
    function test_admin_cannot_bypass_bridge_to_promote() public {
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        modelRegistry.promote("arkhe-chat", "1.0.0");
    }

    /// 3. Mandato ausente ou expirado retorna `REJECTED_NO_MANDATE` sem mutar nenhum registro.
    function test_missing_or_expired_mandate_returns_rejected_no_mandate_without_mutating_state() public {
        // 3a. Agents DAO ausente
        Uni7BridgeReceiver.PromotionPayload memory missingAgentsDao = _buildPayload(
            1,
            keccak256("prop-no-agents-dao"),
            "1.0.0",
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            uint64(block.timestamp + 3_600),
            true,
            false
        );
        Uni7BridgeReceiver.RelayResult memory res1 = bridge.relayPromotion(
            missingAgentsDao,
            _sign(RELAYER_PK, missingAgentsDao),
            abi.encodePacked(relayer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(res1.promoted);
        assertEq(res1.reasonCode, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(modelRegistry.modelCount(), 0);
        assertEq(bridge.lastBridgeNonce(), 0);

        // 3b. Mandato expirado (`expiresAt <= block.timestamp`)
        Uni7BridgeReceiver.PromotionPayload memory expired = _buildPayload(
            1,
            keccak256("prop-expired"),
            "1.0.0",
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            uint64(block.timestamp),
            true,
            true
        );
        Uni7BridgeReceiver.RelayResult memory res2 = bridge.relayPromotion(
            expired, _sign(RELAYER_PK, expired), abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(res2.promoted);
        assertEq(res2.reasonCode, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(modelRegistry.modelCount(), 0);
        assertEq(bridge.lastBridgeNonce(), 0);
    }

    /// 4. Replay, chain-ID errado (`juno-1` ou outro EVM chainId) e assinatura inválida revertem sem mutar estado.
    function test_replay_chain_id_binding_and_invalid_signature_revert() public {
        Uni7BridgeReceiver.PromotionPayload memory p1 = _buildPayload(
            1,
            keccak256("prop-replay"),
            "1.0.0",
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            uint64(block.timestamp + 3_600),
            true,
            true
        );
        bytes memory sig1 = _sign(RELAYER_PK, p1);
        bridge.relayPromotion(p1, sig1, abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1);

        // 4a. Replay exato deve reverter com BridgeReplayDetected.
        vm.expectRevert(Uni7BridgeReceiver.BridgeReplayDetected.selector);
        bridge.relayPromotion(p1, sig1, abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1);

        // 4b. Origem `juno-1` rejeitada (somente `uni-7`).
        Uni7BridgeReceiver.PromotionPayload memory wrongSource = _buildPayload(
            2,
            keccak256("prop-juno1"),
            "2.0.0",
            address(modelV2),
            HASH_V1,
            HASH_V2,
            uint64(block.timestamp + 3_600),
            true,
            true
        );
        wrongSource.sourceChainId = JUNO1_CHAIN_ID;
        bytes memory sigWrongSource = _sign(RELAYER_PK, wrongSource);
        vm.expectRevert(Uni7BridgeReceiver.InvalidSourceChain.selector);
        bridge.relayPromotion(
            wrongSource, sigWrongSource, abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // 4c. Target EVM chainId divergente deve reverter com InvalidTargetChain.
        Uni7BridgeReceiver.PromotionPayload memory wrongTarget = _buildPayload(
            2,
            keccak256("prop-wrong-chain"),
            "2.0.0",
            address(modelV2),
            HASH_V1,
            HASH_V2,
            uint64(block.timestamp + 3_600),
            true,
            true
        );
        wrongTarget.targetChainId = block.chainid + 1;
        bytes memory sigWrongTarget = _sign(RELAYER_PK, wrongTarget);
        vm.expectRevert(Uni7BridgeReceiver.InvalidTargetChain.selector);
        bridge.relayPromotion(
            wrongTarget, sigWrongTarget, abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // 4d. Assinatura de relayer não autorizado reverte com InvalidBridgeSignature.
        Uni7BridgeReceiver.PromotionPayload memory p2 = _buildPayload(
            2,
            keccak256("prop-bad-sig"),
            "2.0.0",
            address(modelV2),
            HASH_V1,
            HASH_V2,
            uint64(block.timestamp + 3_600),
            true,
            true
        );
        bytes memory badSig = _sign(ATTACKER_PK, p2);
        vm.expectRevert(Uni7BridgeReceiver.InvalidBridgeSignature.selector);
        bridge.relayPromotion(p2, badSig, abi.encodePacked(vm.addr(ATTACKER_PK)), ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertEq(modelRegistry.modelCount(), 1);
    }

    /// 5. Atomicidade: se `ModelVersionRegistry` rejeitar alias mutável ("latest"), `ModelRegistry` também reverte.
    function test_atomicity_reverts_model_registry_if_version_registry_rejects() public {
        Uni7BridgeReceiver.PromotionPayload memory aliasPayload = _buildPayload(
            1,
            keccak256("prop-alias"),
            "latest",
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            uint64(block.timestamp + 3_600),
            true,
            true
        );
        bytes memory sig = _sign(RELAYER_PK, aliasPayload);

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.InvalidModelVersion.selector, "latest"));
        bridge.relayPromotion(aliasPayload, sig, abi.encodePacked(relayer), ReasonCodes.SCHEME_ECDSA_SECP256K1);

        assertEq(modelRegistry.modelCount(), 0);
        assertEq(bridge.lastBridgeNonce(), 0);
    }

    /// 6. O `MetacognitiveGate.sol` legado foi aposentado atomicamente e retorna `REJECTED_NO_MANDATE`.
    function test_legacy_evm_metacognitive_gate_is_retired_after_bridge_binding() public {
        assertTrue(legacyGate.retired());
        assertEq(legacyGate.replacementBridge(), address(bridge));
        assertEq(modelRegistry.gateAdapter(), address(bridge));

        MetacognitiveGate.Proposal memory legacyProp = MetacognitiveGate.Proposal({
            proposalId: keccak256("legacy-prop"),
            newModelId: keccak256("legacy-model"),
            newModelAddress: address(modelV1),
            modelHashBefore: INITIAL_MODEL_HASH,
            modelHashAfter: HASH_V1,
            deltaNorm: 1_000_000,
            recomputedDeltaNorm: 1_000_000,
            budgetRatio: 100_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            transitionProof: hex""
        });

        MetacognitiveGate.GateDecision memory decision =
            legacyGate.evaluateAndRegister(legacyProp, hex"", LEGACY_TRAINER_PUBKEY);
        assertFalse(decision.approved);
        assertEq(decision.status, ReasonCodes.REJECTED_NO_MANDATE);
        assertEq(modelRegistry.modelCount(), 0);
    }
}
