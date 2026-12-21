// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {Strings} from "@openzeppelin/contracts/utils/Strings.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {MockL2NormVerifier} from "./MockL2NormVerifier.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";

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

/// @title CrossVmGoldenVectorsTest
/// @notice Valida paridade determinística entre Solidity, Arbitrum Stylus e CosmWasm
///         usando os vetores dourados canônicos de `contracts/golden-vectors/cross-vm-vectors.json`.
contract CrossVmGoldenVectorsTest is Test {
    using stdJson for string;

    bytes private constant SIGNER_PUBKEY = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    bytes private constant DUMMY_ED25519_SIG =
        hex"01010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202";

    address private daoDao = address(0xDA01);
    address private agentsDao = address(0xDA02);

    GoldenEd25519Verifier private verifier;
    MockL2NormVerifier private l2Verifier;
    bytes32 private initialModelHash;
    ModelRegistry private modelRegistry;
    MetacognitiveGate private gate;
    MockChatModel private mockModel;
    ProofSchemeRouter private router;
    WavsSgxTeeVerifier private teeVerifier;

    function setUp() public {
        vm.warp(1_799_999_999);

        verifier = new GoldenEd25519Verifier();
        l2Verifier = new MockL2NormVerifier();
        initialModelHash = keccak256(l2Verifier.packScalar(0));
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
            verifier, l2Verifier, modelRegistry, policy, scopes, signers, initialModelHash, daoDao, agentsDao
        );
        modelRegistry.setGateAdapter(address(gate));

        router = new ProofSchemeRouter(address(this));
        teeVerifier = new WavsSgxTeeVerifier(address(this), 3600);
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

    function _goldenProposal(
        bytes32 pid,
        bytes32 mid,
        int256 weightAfter,
        uint256 deltaNorm,
        uint256 budgetRatio,
        uint256 forgettingEstimate,
        string memory targetScope
    ) internal view returns (MetacognitiveGate.Proposal memory) {
        bytes memory wb = l2Verifier.packScalar(0);
        bytes memory wa = l2Verifier.packScalar(weightAfter);
        return MetacognitiveGate.Proposal({
            proposalId: pid,
            newModelId: mid,
            newModelAddress: address(mockModel),
            modelHashBefore: keccak256(wb),
            modelHashAfter: keccak256(wa),
            deltaNorm: deltaNorm,
            recomputedDeltaNorm: deltaNorm,
            budgetRatio: budgetRatio,
            forgettingEstimate: forgettingEstimate,
            targetScope: targetScope,
            weightsBeforePacked: wb,
            weightsAfterPacked: wa
        });
    }

    /// @notice Verifica todos os 5 vetores dourados do MetacognitiveGate contra digests SHA-256 canônicos.
    function test_golden_vectors_metacognitive_gate_decisions_and_digests() public {
        bytes32 hashV1 = keccak256(l2Verifier.packScalar(1_000_000));
        bytes32 hashV6 = keccak256(l2Verifier.packScalar(6_000_000));

        // gv-002: mandato incompleto (somente DAODAO) -> REJECTED_NO_MANDATE
        {
            bytes32 pid = keccak256("gv-002");
            bytes32 mid = keccak256("model-gv-002");
            vm.prank(daoDao);
            gate.approveMandateByDaoDao(pid, mid, hashV1, uint64(block.timestamp + 3600));

            MetacognitiveGate.Proposal memory p =
                _goldenProposal(pid, mid, 1_000_000, 1_000_000, 250_000, 50_000, "lifelong_projector.encoder");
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
            _approveMandate(pid, mid, hashV1);

            MetacognitiveGate.Proposal memory p =
                _goldenProposal(pid, mid, 1_000_000, 1_000_000, 250_000, 50_000, "metacognitive.gate.override");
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
            _approveMandate(pid, mid, hashV6);

            MetacognitiveGate.Proposal memory p =
                _goldenProposal(pid, mid, 6_000_000, 6_000_000, 250_000, 50_000, "lifelong_projector.encoder");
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
            _approveMandate(pid, mid, hashV1);

            MetacognitiveGate.Proposal memory p =
                _goldenProposal(pid, mid, 1_000_000, 1_000_000, 250_000, 200_000, "lifelong_projector.encoder");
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
            _approveMandate(pid, mid, hashV1);

            MetacognitiveGate.Proposal memory p =
                _goldenProposal(pid, mid, 1_000_000, 1_000_000, 250_000, 50_000, "lifelong_projector.encoder");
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

        // gv-006 e gv-007: compromissos de vetores de pesos multi-elemento (válido 3-4-5 e pesos sintéticos divergentes).
        {
            int64[] memory before2d = new int64[](2);
            before2d[0] = 0;
            before2d[1] = 0;
            int64[] memory after2d = new int64[](2);
            after2d[0] = 3_000_000;
            after2d[1] = 4_000_000;
            int64[] memory syntheticAfter2d = new int64[](2);
            syntheticAfter2d[0] = 1_000_000;
            syntheticAfter2d[1] = 0;

            bytes memory wb2d = l2Verifier.packVector(before2d);
            bytes memory wa2d = l2Verifier.packVector(after2d);
            bytes memory waSynth = l2Verifier.packVector(syntheticAfter2d);
            bytes32 hashBefore2d = keccak256(wb2d);
            bytes32 hashAfter2d = keccak256(wa2d);

            ModelRegistry reg2d = new ModelRegistry();
            MetacognitiveGate.GatePolicy memory policy2d = MetacognitiveGate.GatePolicy({
                maxDeltaNorm: 5_000_000,
                maxBudgetRatio: 800_000,
                maxForgettingTolerance: 150_000,
                maxCumulativeDeltaNorm: 10_000_000,
                deltaTolerance: 1
            });
            string[] memory scopes2d = new string[](1);
            scopes2d[0] = "lifelong_projector.encoder";
            bytes[] memory signers2d = new bytes[](1);
            signers2d[0] = SIGNER_PUBKEY;
            MetacognitiveGate gate2d = new MetacognitiveGate(
                verifier, l2Verifier, reg2d, policy2d, scopes2d, signers2d, hashBefore2d, daoDao, agentsDao
            );
            reg2d.setGateAdapter(address(gate2d));

            // gv-007: pesos sintéticos [1_000_000, 0] com hash comprometido para [3_000_000, 4_000_000] -> REJECTED_FALSIFIED_METRICS
            {
                bytes32 pid7 = keccak256("gv-007");
                bytes32 mid7 = keccak256("model-gv-007");
                uint64 exp7 = uint64(block.timestamp + 3600);
                vm.prank(daoDao);
                gate2d.approveMandateByDaoDao(pid7, mid7, hashAfter2d, exp7);
                vm.prank(agentsDao);
                gate2d.approveMandateByAgentsDao(pid7, mid7, hashAfter2d, exp7);

                MetacognitiveGate.Proposal memory p7 = MetacognitiveGate.Proposal({
                    proposalId: pid7,
                    newModelId: mid7,
                    newModelAddress: address(mockModel),
                    modelHashBefore: hashBefore2d,
                    modelHashAfter: hashAfter2d,
                    deltaNorm: 1_000_000,
                    recomputedDeltaNorm: 1_000_000,
                    budgetRatio: 250_000,
                    forgettingEstimate: 50_000,
                    targetScope: "lifelong_projector.encoder",
                    weightsBeforePacked: wb2d,
                    weightsAfterPacked: waSynth
                });
                MetacognitiveGate.GateDecision memory d7 =
                    gate2d.evaluateAndRegister(p7, _signProposal(p7), SIGNER_PUBKEY);
                assertFalse(d7.approved);
                assertEq(d7.status, ReasonCodes.REJECTED_FALSIFIED_METRICS);
                assertEq(d7.recomputedDeltaNorm, 0);
                assertEq(
                    _crossVmDigest(
                        "gv-007",
                        "lifelong_projector.encoder",
                        uint64(d7.recomputedDeltaNorm),
                        250_000,
                        50_000,
                        d7.approved,
                        "REJECTED_FALSIFIED_METRICS"
                    ),
                    0x208e1863f2635e994b98287c955f648fe436cf5468a000ca5b7c66177e87c91f
                );
            }

            // gv-006: compromisso válido 3-4-5 -> AUTHORIZED_FOR_INTEGRATION
            {
                bytes32 pid6 = keccak256("gv-006");
                bytes32 mid6 = keccak256("model-gv-006");
                uint64 exp6 = uint64(block.timestamp + 3600);
                vm.prank(daoDao);
                gate2d.approveMandateByDaoDao(pid6, mid6, hashAfter2d, exp6);
                vm.prank(agentsDao);
                gate2d.approveMandateByAgentsDao(pid6, mid6, hashAfter2d, exp6);

                MetacognitiveGate.Proposal memory p6 = MetacognitiveGate.Proposal({
                    proposalId: pid6,
                    newModelId: mid6,
                    newModelAddress: address(mockModel),
                    modelHashBefore: hashBefore2d,
                    modelHashAfter: hashAfter2d,
                    deltaNorm: 5_000_000,
                    recomputedDeltaNorm: 5_000_000,
                    budgetRatio: 500_000,
                    forgettingEstimate: 50_000,
                    targetScope: "lifelong_projector.encoder",
                    weightsBeforePacked: wb2d,
                    weightsAfterPacked: wa2d
                });
                MetacognitiveGate.GateDecision memory d6 =
                    gate2d.evaluateAndRegister(p6, _signProposal(p6), SIGNER_PUBKEY);
                assertTrue(d6.approved);
                assertEq(d6.status, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
                assertEq(d6.recomputedDeltaNorm, 5_000_000);
                assertEq(
                    _crossVmDigest(
                        "gv-006",
                        "lifelong_projector.encoder",
                        uint64(d6.recomputedDeltaNorm),
                        500_000,
                        50_000,
                        d6.approved,
                        "AUTHORIZED_FOR_INTEGRATION"
                    ),
                    0xc7ed9171a767ce543eb2941271b8a740b6de7bdadb9006bbcb95e7e3bd09b148
                );
            }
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

    /// @notice Verifica paridade byte-a-byte entre `WavsSgxTeeVerifier.sol`, `proof-scheme-router`
    ///         e `arkhe-tee` para todos os vetores `tee_co_attestation_v2_vectors` em `cross-vm-vectors.json`.
    function test_golden_vectors_tee_co_attestation_v2_workload_binding_parity() public view {
        string memory json = vm.readFile("../golden-vectors/cross-vm-vectors.json");

        uint256 count = 0;
        for (uint256 i = 0;; i++) {
            string memory prefix =
                string.concat(".proof_scheme_router.tee_co_attestation_v2_vectors[", Strings.toString(i), "]");
            if (!vm.keyExistsJson(json, prefix)) {
                break;
            }
            count++;

            string memory name = json.readString(string.concat(prefix, ".name"));
            string memory domain = json.readString(string.concat(prefix, ".domain"));
            string memory schemeName = json.readString(string.concat(prefix, ".scheme_name"));
            bytes32 schemeId = json.readBytes32(string.concat(prefix, ".scheme_id_hex"));
            bytes32 actionDigest = json.readBytes32(string.concat(prefix, ".action_digest_hex"));
            bytes32 proofDigest = json.readBytes32(string.concat(prefix, ".proof_digest_hex"));
            bytes32 workloadId = json.readBytes32(string.concat(prefix, ".workload_id_hex"));
            bytes32 expectedDigest = json.readBytes32(string.concat(prefix, ".expected_report_data_digest_sha256"));
            bytes memory expectedReportData = json.readBytes(string.concat(prefix, ".expected_report_data_hex"));

            assertEq(bytes(domain), teeVerifier.CO_ATTESTATION_DOMAIN_V2(), name);
            assertEq(keccak256(bytes(schemeName)), schemeId, name);

            bytes32 actualById = teeVerifier.computeReportDataDigest(schemeId, actionDigest, proofDigest, workloadId);
            bytes32 actualByTag =
                teeVerifier.computeReportDataDigestByTag(schemeName, actionDigest, proofDigest, workloadId);
            bytes memory actualFull = teeVerifier.computeReportData(schemeId, actionDigest, proofDigest, workloadId);

            assertEq(actualById, expectedDigest, name);
            assertEq(actualByTag, expectedDigest, name);
            assertEq(actualFull, expectedReportData, name);
            assertEq(actualFull.length, 64, name);

            // Garante que a ordem invertida (`workloadId || proofDigest`) nunca coincide com o vetor canônico.
            bytes32 swapped = teeVerifier.computeReportDataDigest(schemeId, actionDigest, workloadId, proofDigest);
            assertTrue(swapped != expectedDigest, name);
        }

        assertGe(count, 2, "cross-vm-vectors.json deve conter ao menos 2 vetores TEE V2");
    }
}
