// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {ITransitionProofVerifier, MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

contract GoldenEd25519Verifier is ISignatureVerifier {
    function verify(bytes32, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        pure
        override
        returns (bool, bytes32)
    {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (pubkey.length != 32 || signature.length != 64) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }
        return (true, ReasonCodes.APPROVED);
    }
}

contract GoldenTransitionProofVerifier is ITransitionProofVerifier {
    function verifyTransitionProof(bytes32, bytes32, uint256, uint256, uint256, bytes calldata)
        external
        pure
        override
        returns (bool, bytes32)
    {
        return (true, ReasonCodes.APPROVED);
    }
}

/// @title CrossVmGoldenVectorsTest
/// @notice Valida paridade determinística entre Solidity, Arbitrum Stylus e CosmWasm
///         usando os vetores dourados canônicos de `contracts/golden-vectors/cross-vm-vectors.json`.
contract CrossVmGoldenVectorsTest is Test {
    bytes32 private constant INITIAL_MODEL_HASH = keccak256("golden-weights-v0");
    bytes32 private constant HASH_V1 = keccak256("golden-weights-v1");
    bytes private constant SIGNER_PUBKEY = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    bytes private constant DUMMY_ED25519_SIG =
        hex"01010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202";

    address private daoDao = address(0xDA01);
    address private agentsDao = address(0xDA02);

    GoldenEd25519Verifier private verifier;
    GoldenTransitionProofVerifier private proofVerifier;
    ModelRegistry private modelRegistry;
    MetacognitiveGate private gate;
    MockChatModel private mockModel;
    ProofSchemeRouter private router;

    function setUp() public {
        vm.warp(1_799_999_999);

        verifier = new GoldenEd25519Verifier();
        proofVerifier = new GoldenTransitionProofVerifier();
        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("golden-model", bytes("ok"), keccak256("golden-salt"));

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
        signers[0] = SIGNER_PUBKEY;

        gate = new MetacognitiveGate(
            verifier, proofVerifier, modelRegistry, policy, scopes, signers, INITIAL_MODEL_HASH, daoDao, agentsDao
        );
        modelRegistry.setGateAdapter(address(gate));

        router = new ProofSchemeRouter(address(this));
    }

    function _crossVmDigest(
        string memory proposalId,
        string memory scope,
        uint64 recomputedDeltaNorm,
        uint64 budgetRatio,
        uint64 forgettingEstimate,
        bool approved,
        string memory status
    ) internal pure returns (bytes32) {
        return sha256(
            abi.encodePacked(
                "ARKHE_CROSS_VM_GATE_DECISION_V1|",
                proposalId,
                "|",
                scope,
                "|",
                Strings.toString(recomputedDeltaNorm),
                "|",
                Strings.toString(budgetRatio),
                "|",
                Strings.toString(forgettingEstimate),
                "|",
                approved ? "true" : "false",
                "|",
                status
            )
        );
    }

    function _signProposal(MetacognitiveGate.Proposal memory) internal pure returns (bytes memory) {
        return DUMMY_ED25519_SIG;
    }

    function _approveMandate(bytes32 proposalId, bytes32 modelId, bytes32 hashAfter) internal {
        uint64 expiresAt = uint64(block.timestamp + 3600);
        vm.prank(daoDao);
        gate.approveMandateByDaoDao(proposalId, modelId, hashAfter, expiresAt);
        vm.prank(agentsDao);
        gate.approveMandateByAgentsDao(proposalId, modelId, hashAfter, expiresAt);
    }

    /// @notice Verifica todos os 5 vetores dourados do MetacognitiveGate contra digests SHA-256 canônicos.
    function test_golden_vectors_metacognitive_gate_decisions_and_digests() public {
        // gv-002: mandato incompleto (somente DAODAO) -> REJECTED_NO_MANDATE
        {
            bytes32 pid = keccak256("gv-002");
            bytes32 mid = keccak256("model-gv-002");
            vm.prank(daoDao);
            gate.approveMandateByDaoDao(pid, mid, HASH_V1, uint64(block.timestamp + 3600));

            MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
                proposalId: pid,
                newModelId: mid,
                newModelAddress: address(mockModel),
                modelHashBefore: INITIAL_MODEL_HASH,
                modelHashAfter: HASH_V1,
                deltaNorm: 1_000_000,
                recomputedDeltaNorm: 1_000_000,
                budgetRatio: 250_000,
                forgettingEstimate: 50_000,
                targetScope: "lifelong_projector.encoder",
                transitionProof: hex"01"
            });
            MetacognitiveGate.GateDecision memory d = gate.evaluateAndRegister(p, _signProposal(p), SIGNER_PUBKEY);
            assertFalse(d.approved);
            assertEq(d.status, ReasonCodes.REJECTED_NO_MANDATE);
            assertEq(
                _crossVmDigest(
                    "gv-002",
                    "lifelong_projector.encoder",
                    1_000_000,
                    250_000,
                    50_000,
                    d.approved,
                    "REJECTED_NO_MANDATE"
                ),
                0xccd8b981d5e2df23f1a333e3a60ff3696fedd1a203b1e288f85fd699fe36062a
            );
        }

        // gv-003: escopo proibido -> REJECTED_AUTHORITY_VIOLATION
        {
            bytes32 pid = keccak256("gv-003");
            bytes32 mid = keccak256("model-gv-003");
            _approveMandate(pid, mid, HASH_V1);

            MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
                proposalId: pid,
                newModelId: mid,
                newModelAddress: address(mockModel),
                modelHashBefore: INITIAL_MODEL_HASH,
                modelHashAfter: HASH_V1,
                deltaNorm: 1_000_000,
                recomputedDeltaNorm: 1_000_000,
                budgetRatio: 250_000,
                forgettingEstimate: 50_000,
                targetScope: "metacognitive.gate.override",
                transitionProof: hex"01"
            });
            MetacognitiveGate.GateDecision memory d = gate.evaluateAndRegister(p, _signProposal(p), SIGNER_PUBKEY);
            assertFalse(d.approved);
            assertEq(d.status, ReasonCodes.REJECTED_AUTHORITY_VIOLATION);
            assertEq(
                _crossVmDigest(
                    "gv-003",
                    "metacognitive.gate.override",
                    1_000_000,
                    250_000,
                    50_000,
                    d.approved,
                    "REJECTED_AUTHORITY_VIOLATION"
                ),
                0xf5b0d805ac02eae66ca177fb392fa38f77ffabe4774f885ca487eaec7b40fd5e
            );
        }

        // gv-004: delta_norm acima do teto -> REJECTED_DELTA_NORM_VIOLATION
        {
            bytes32 pid = keccak256("gv-004");
            bytes32 mid = keccak256("model-gv-004");
            _approveMandate(pid, mid, HASH_V1);

            MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
                proposalId: pid,
                newModelId: mid,
                newModelAddress: address(mockModel),
                modelHashBefore: INITIAL_MODEL_HASH,
                modelHashAfter: HASH_V1,
                deltaNorm: 6_000_000,
                recomputedDeltaNorm: 6_000_000,
                budgetRatio: 250_000,
                forgettingEstimate: 50_000,
                targetScope: "lifelong_projector.encoder",
                transitionProof: hex"01"
            });
            MetacognitiveGate.GateDecision memory d = gate.evaluateAndRegister(p, _signProposal(p), SIGNER_PUBKEY);
            assertFalse(d.approved);
            assertEq(d.status, ReasonCodes.REJECTED_DELTA_NORM_VIOLATION);
            assertEq(
                _crossVmDigest(
                    "gv-004",
                    "lifelong_projector.encoder",
                    6_000_000,
                    250_000,
                    50_000,
                    d.approved,
                    "REJECTED_DELTA_NORM_VIOLATION"
                ),
                0xd69979e055eb13ef0c2f3b71db2a66fbfa75987c3971b28a8759d5d32f8a2c71
            );
        }

        // gv-005: forgetting_estimate acima da tolerância -> REJECTED_CATASTROPHIC_FORGETTING_RISK
        {
            bytes32 pid = keccak256("gv-005");
            bytes32 mid = keccak256("model-gv-005");
            _approveMandate(pid, mid, HASH_V1);

            MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
                proposalId: pid,
                newModelId: mid,
                newModelAddress: address(mockModel),
                modelHashBefore: INITIAL_MODEL_HASH,
                modelHashAfter: HASH_V1,
                deltaNorm: 1_000_000,
                recomputedDeltaNorm: 1_000_000,
                budgetRatio: 250_000,
                forgettingEstimate: 200_000,
                targetScope: "lifelong_projector.encoder",
                transitionProof: hex"01"
            });
            MetacognitiveGate.GateDecision memory d = gate.evaluateAndRegister(p, _signProposal(p), SIGNER_PUBKEY);
            assertFalse(d.approved);
            assertEq(d.status, ReasonCodes.REJECTED_CATASTROPHIC_FORGETTING_RISK);
            assertEq(
                _crossVmDigest(
                    "gv-005",
                    "lifelong_projector.encoder",
                    1_000_000,
                    250_000,
                    200_000,
                    d.approved,
                    "REJECTED_CATASTROPHIC_FORGETTING_RISK"
                ),
                0x2a745a87937a6c3d9eb6abf9adac082dde6c469fdb7c3aeb3483d5989aac09d1
            );
        }

        // gv-001: transição válida com mandato duplo -> AUTHORIZED_FOR_INTEGRATION
        {
            bytes32 pid = keccak256("gv-001");
            bytes32 mid = keccak256("model-gv-001");
            _approveMandate(pid, mid, HASH_V1);

            MetacognitiveGate.Proposal memory p = MetacognitiveGate.Proposal({
                proposalId: pid,
                newModelId: mid,
                newModelAddress: address(mockModel),
                modelHashBefore: INITIAL_MODEL_HASH,
                modelHashAfter: HASH_V1,
                deltaNorm: 1_000_000,
                recomputedDeltaNorm: 1_000_000,
                budgetRatio: 250_000,
                forgettingEstimate: 50_000,
                targetScope: "lifelong_projector.encoder",
                transitionProof: hex"01"
            });
            MetacognitiveGate.GateDecision memory d = gate.evaluateAndRegister(p, _signProposal(p), SIGNER_PUBKEY);
            assertTrue(d.approved);
            assertEq(d.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
            assertEq(
                _crossVmDigest(
                    "gv-001",
                    "lifelong_projector.encoder",
                    1_000_000,
                    250_000,
                    50_000,
                    d.approved,
                    "AUTHORIZED_FOR_INTEGRATION"
                ),
                0x216ac891e5ddf7bff9448f4c5f3fc0b72129b70fab2de17762daaf58e27106a9
            );
        }
    }

    /// @notice Verifica IDs canônicos keccak256 e política de ciclo de vida do ProofSchemeRouter.
    function test_golden_vectors_proof_scheme_router_parity() public {
        assertEq(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16,
            bytes32(0x15871e53162fb5e77cda3132b8566f1eab17eb02cbb028bfb25027e1c5b11c4c)
        );
        assertEq(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16,
            bytes32(0xd51bae8be05673a4f91326185fcc8a393171a8154078282d10f1bee27e417a74)
        );
        assertEq(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            bytes32(0xd8235ae526199a5aac16bf21d512e05a93df309fbf891f83adb281c64460efb7)
        );

        // BN254 sem TEE co-attestation deve reverter
        vm.expectRevert(ProofSchemeRouter.Bn254RequiresTeeCoAttestation.selector);
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 1_800_000_000, false
        );

        // 1. BN254 Active antes do sunset
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BN254_GROTH16, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 1_800_000_000, true
        );
        (bool active1, bytes32 reason1, bool tee1) = router.evaluateSchemePolicy(ReasonCodes.PROOF_SCHEME_BN254_GROTH16);
        assertTrue(active1);
        assertEq(reason1, ReasonCodes.APPROVED);
        assertTrue(tee1);

        // 2. BN254 Active no sunset exato -> REJECTED_DEPRECATED_PROOF_SCHEME
        vm.warp(1_800_000_000);
        (bool active2, bytes32 reason2,) = router.evaluateSchemePolicy(ReasonCodes.PROOF_SCHEME_BN254_GROTH16);
        assertFalse(active2);
        assertEq(reason2, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // 3. BLS12-381 Deprecated
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ProofSchemeRouter.ProofSchemeStatus.DEPRECATED, 0, true
        );
        (bool active3, bytes32 reason3,) = router.evaluateSchemePolicy(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        assertFalse(active3);
        assertEq(reason3, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);

        // 4. PQ STARK Revoked
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.REVOKED, 0, false
        );
        (bool active4, bytes32 reason4,) = router.evaluateSchemePolicy(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
        assertFalse(active4);
        assertEq(reason4, ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME);
    }
}
