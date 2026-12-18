// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {ArkheZkVerifierAdapter} from "../ArkheZkVerifierAdapter.sol";
import {Governance} from "../Governance.sol";
import {InferenceAttestation} from "../InferenceAttestation.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

/**
 * @title InferenceAttestationTest
 * @notice Foundry unit tests confirming on-chain SNARK verification for AFiR, Intel TDX,
 *         and ZKML routes, rejection of forged proofs, and timelocked Governance.sol control
 *         over verifier key (vkey) rotation.
 */
contract InferenceAttestationTest is ZkTestHelper {
    ArkheZkVerifier internal verifier;
    ArkheZkVerifierAdapter internal bftAdapter;
    Governance internal governance;
    InferenceAttestation internal registry;

    bytes32 internal bftVKey;
    bytes32 internal afirVKey;
    bytes32 internal tdxVKey;
    bytes32 internal zkmlVKey;

    bytes32 internal validatorSetHash = keccak256("openclaw-committee-epoch-1");
    uint64 internal constant INITIAL_EPOCH = 1;
    uint256 internal constant INITIAL_TOTAL_WEIGHT = 4;
    uint256 internal constant TIMELOCK_DELAY = 2 hours;

    address internal relayer = address(0xBEEF);
    address internal attacker = address(0xBAD);

    function setUp() public {
        bftVKey = _vkey("openclaw-bft-v1");
        afirVKey = _vkey("arkhe-afir-mldsa65-v1");
        tdxVKey = _vkey("arkhe-intel-tdx-v1");
        zkmlVKey = _vkey("arkhe-zkml-v1");

        verifier = new ArkheZkVerifier(address(this), _testVerifyingKey());
        bftAdapter = new ArkheZkVerifierAdapter(
            verifier,
            keccak256("PROOF_SCHEME_BN254_GROTH16")
        );
        governance = new Governance(
            bftAdapter,
            keccak256("PROOF_SCHEME_BN254_GROTH16"),
            bftVKey,
            validatorSetHash,
            INITIAL_EPOCH,
            INITIAL_TOTAL_WEIGHT,
            TIMELOCK_DELAY
        );
        verifier.setGovernance(address(governance));

        registry = new InferenceAttestation(
            verifier,
            address(governance),
            afirVKey,
            tdxVKey,
            zkmlVKey
        );
    }

    function _encodeInferencePV(
        bytes32 root,
        string memory cid,
        InferenceAttestation.ProvenanceRoute route,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes32 proverPubkeyHash
    ) internal view returns (bytes memory) {
        return abi.encode(
            InferenceAttestation.InferencePublicValues({
                chainId: block.chainid,
                verifyingContract: address(registry),
                inferenceRoot: root,
                modelWeightsCidHash: keccak256(bytes(cid)),
                provenanceRoute: route,
                proofDigest: proofDigest,
                measurementDigest: measurementDigest,
                proverPubkeyHash: proverPubkeyHash
            })
        );
    }

    function testPermissionlessSnarkVerificationAcrossAllProvenanceRoutes() public {
        // 1. AFiR route
        string memory cid = "bafk2-llama3-weights";
        bytes memory afirPv = _encodeInferencePV(
            keccak256("spice-root-afir"),
            cid,
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("afir-receipt-blake3"),
            bytes32(0),
            keccak256("mldsa65-node-pubkey")
        );
        bytes memory afirProof = _makeGroth16Proof(afirVKey, afirPv);

        vm.prank(relayer);
        bytes32 afirId = registry.recordAttestationWithProof(cid, afirPv, afirProof);
        require(registry.isAttestationVerified(afirId), "AFiR attestation must verify");
        require(registry.verifyAttestation(afirId), "verifyAttestation alias must return true");

        // 2. Intel TDX route
        bytes memory tdxPv = _encodeInferencePV(
            keccak256("spice-root-tdx"),
            cid,
            InferenceAttestation.ProvenanceRoute.TeeAccelerated,
            keccak256("tdx-quote-digest"),
            keccak256("tdx-mrtd-measurement"),
            keccak256("tdx-enclave-id")
        );
        bytes memory tdxProof = _makeGroth16Proof(tdxVKey, tdxPv);

        vm.prank(relayer);
        bytes32 tdxId = registry.recordAttestationWithProof(cid, tdxPv, tdxProof);
        require(registry.isAttestationVerified(tdxId), "TDX attestation must verify");

        // 3. ZKML route
        bytes memory zkmlPv = _encodeInferencePV(
            keccak256("spice-root-zkml"),
            cid,
            InferenceAttestation.ProvenanceRoute.ZkmlCertified,
            keccak256("zkml-proof-digest"),
            bytes32(0),
            keccak256("zkml-prover-id")
        );
        bytes memory zkmlProof = _makeGroth16Proof(zkmlVKey, zkmlPv);

        vm.prank(relayer);
        bytes32 zkmlId = registry.recordAttestationWithProof(cid, zkmlPv, zkmlProof);
        require(registry.isAttestationVerified(zkmlId), "ZKML attestation must verify");
    }

    function testRejectsForgedProofAndCidMismatch() public {
        string memory cid = "bafk2-weights-real";
        bytes memory pv = _encodeInferencePV(
            keccak256("root-1"),
            cid,
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("digest-1"),
            bytes32(0),
            keccak256("prover-1")
        );

        // Proof signed with wrong route vkey (TDX vkey instead of AFiR vkey)
        bytes memory wrongRouteProof = _makeGroth16Proof(tdxVKey, pv);
        vm.expectRevert(InferenceAttestation.InvalidProof.selector);
        registry.recordAttestationWithProof(cid, pv, wrongRouteProof);

        // Mismatched modelWeightsCid
        bytes memory validProof = _makeGroth16Proof(afirVKey, pv);
        vm.expectRevert(InferenceAttestation.ModelWeightsCidMismatch.selector);
        registry.recordAttestationWithProof("bafk2-weights-tampered", pv, validProof);
    }

    function testEoaCannotRotateVKeyDirectly() public {
        bytes32 newVKey = _vkey("arkhe-afir-mldsa65-v2");
        vm.prank(attacker);
        vm.expectRevert(InferenceAttestation.UnauthorizedGovernance.selector);
        registry.rotateRouteVKey(InferenceAttestation.ProvenanceRoute.AfirDefault, newVKey);
    }

    function testTimelockedGovernanceControlsVKeyRotation() public {
        bytes32 newAfirVKey = _vkey("arkhe-afir-mldsa65-v2");
        bytes memory rotateCall = abi.encodeCall(
            InferenceAttestation.rotateRouteVKey,
            (InferenceAttestation.ProvenanceRoute.AfirDefault, newAfirVKey)
        );

        // 1. Propose vkey upgrade through Governance.sol
        bytes32 proposalId = governance.createActionProposal(
            keccak256("rotate-afir-vkey-v2"),
            "Rotate AFiR guest vkey to v2",
            1 days,
            address(registry),
            rotateCall
        );

        // 2. Ratify via BFT quorum SNARK proof
        bytes memory bftPv = abi.encode(
            Governance.BftQuorumPublicValues({
                chainId: block.chainid,
                governanceContract: address(governance),
                validatorSetHash: validatorSetHash,
                epoch: INITIAL_EPOCH,
                proposalId: proposalId,
                round: 1,
                approve: true,
                signedWeight: 3,
                totalWeight: INITIAL_TOTAL_WEIGHT,
                certificateHash: keccak256("cert-rotate-vkey")
            })
        );
        bytes memory bftProof = _makeGroth16Proof(bftVKey, bftPv);
        governance.ratifyWithProof(proposalId, bftPv, bftProof);

        // 3. Cannot execute before timelock expires
        vm.expectRevert(Governance.TimelockNotElapsed.selector);
        governance.executeProposal(proposalId);

        // 4. Advance past timelock and execute
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeProposal(proposalId);

        require(
            registry.routeVKeys(InferenceAttestation.ProvenanceRoute.AfirDefault) == newAfirVKey,
            "vkey must rotate to v2"
        );
        require(
            registry.routeVKeyVersion(InferenceAttestation.ProvenanceRoute.AfirDefault) == 2,
            "vkey version must increment to 2"
        );

        // 5. Old v1 proof now fails; new v2 proof succeeds
        string memory cid = "bafk2-post-rotation";
        bytes memory pv = _encodeInferencePV(
            keccak256("root-v2"),
            cid,
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("digest-v2"),
            bytes32(0),
            keccak256("prover-v2")
        );

        bytes memory oldProof = _makeGroth16Proof(afirVKey, pv);
        vm.expectRevert(InferenceAttestation.InvalidProof.selector);
        registry.recordAttestationWithProof(cid, pv, oldProof);

        bytes memory newProof = _makeGroth16Proof(newAfirVKey, pv);
        bytes32 id = registry.recordAttestationWithProof(cid, pv, newProof);
        require(registry.isAttestationVerified(id), "v2 proof must succeed after rotation");
    }
}
