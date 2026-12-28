// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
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
        governance =
            new Governance(verifier, bftVKey, validatorSetHash, INITIAL_EPOCH, INITIAL_TOTAL_WEIGHT, TIMELOCK_DELAY);
        verifier.setGovernance(address(governance));

        registry = new InferenceAttestation(verifier, address(governance), afirVKey, tdxVKey, zkmlVKey);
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
                workloadId: registry.INFERENCE_CLAIM_WORKLOAD_ID(),
                abiVersion: registry.ZKVM_JOURNAL_ABI_VERSION(),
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
            InferenceAttestation.rotateRouteVKey, (InferenceAttestation.ProvenanceRoute.AfirDefault, newAfirVKey)
        );

        // 1. Propose vkey upgrade through Governance.sol
        bytes32 proposalId = governance.createActionProposal(
            keccak256("rotate-afir-vkey-v2"), "Rotate AFiR guest vkey to v2", 1 days, address(registry), rotateCall
        );

        // 2. Ratify via BFT quorum SNARK proof
        bytes memory bftPv = abi.encode(
            Governance.BftQuorumPublicValues({
                workloadId: governance.BFT_QUORUM_WORKLOAD_ID(),
                abiVersion: governance.ZKVM_JOURNAL_ABI_VERSION(),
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

    function testRejectsReplayAndPostRevocationReattestation() public {
        string memory cid = "bafk2-replay-target";
        bytes32 root = keccak256("spice-root-replay");
        bytes32 proofDigest = keccak256("afir-receipt-replay");
        bytes32 measurementDigest = bytes32(0);
        bytes32 proverPubkeyHash = keccak256("mldsa65-prover-replay");

        bytes memory pv = _encodeInferencePV(
            root,
            cid,
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            proofDigest,
            measurementDigest,
            proverPubkeyHash
        );
        bytes memory proof = _makeGroth16Proof(afirVKey, pv);

        bytes32 expectedId = registry.computeAttestationId(
            block.chainid,
            address(registry),
            root,
            keccak256(bytes(cid)),
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            proofDigest,
            measurementDigest,
            proverPubkeyHash
        );

        // 1. Initial recording succeeds with deterministic claim-bound ID
        vm.prank(relayer);
        bytes32 attestationId = registry.recordAttestationWithProof(cid, pv, proof);
        require(attestationId == expectedId, "attestationId must match deterministic computeAttestationId");
        require(registry.isAttestationVerified(attestationId), "initial attestation must verify");
        require(registry.attestationCount() == 1, "attestationCount must be 1");

        // 2. Immediate replay of the exact same proof is rejected fail-closed
        vm.prank(attacker);
        vm.expectRevert(InferenceAttestation.AttestationAlreadyRecorded.selector);
        registry.recordAttestationWithProof(cid, pv, proof);
        require(registry.attestationCount() == 1, "attestationCount must not increment on replay");

        // 3. Direct EOA revocation is rejected
        vm.prank(attacker);
        vm.expectRevert(InferenceAttestation.UnauthorizedGovernance.selector);
        registry.revokeAttestation(attestationId);

        // 4. Revoke attestation through full timelocked Governance.sol proposal flow
        bytes memory revokeCall = abi.encodeCall(InferenceAttestation.revokeAttestation, (attestationId));
        bytes32 proposalId = governance.createActionProposal(
            keccak256("revoke-compromised-attestation"),
            "Revoke compromised inference attestation",
            1 days,
            address(registry),
            revokeCall
        );

        bytes memory bftPv = abi.encode(
            Governance.BftQuorumPublicValues({
                workloadId: governance.BFT_QUORUM_WORKLOAD_ID(),
                abiVersion: governance.ZKVM_JOURNAL_ABI_VERSION(),
                chainId: block.chainid,
                governanceContract: address(governance),
                validatorSetHash: validatorSetHash,
                epoch: INITIAL_EPOCH,
                proposalId: proposalId,
                round: 1,
                approve: true,
                signedWeight: 3,
                totalWeight: INITIAL_TOTAL_WEIGHT,
                certificateHash: keccak256("cert-revoke-attestation")
            })
        );
        bytes memory bftProof = _makeGroth16Proof(bftVKey, bftPv);
        governance.ratifyWithProof(proposalId, bftPv, bftProof);

        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeProposal(proposalId);

        require(!registry.isAttestationVerified(attestationId), "revoked attestation must not verify");
        require(!registry.verifyAttestation(attestationId), "verifyAttestation alias must return false after revoke");
        (,,,,,,,,,, bool exists, bool revoked) = registry.attestations(attestationId);
        require(exists && revoked, "attestation record must remain exists=true and revoked=true");

        // 5. Post-revocation replay / re-attestation attempt must revert fail-closed
        vm.prank(attacker);
        vm.expectRevert(InferenceAttestation.AttestationAlreadyRecorded.selector);
        registry.recordAttestationWithProof(cid, pv, proof);
        require(!registry.isAttestationVerified(attestationId), "revocation must remain irreversible after replay");
        require(registry.attestationCount() == 1, "attestationCount must remain 1 after rejected post-revoke replay");

        // 6. A distinct claim still succeeds independently
        bytes memory distinctPv = _encodeInferencePV(
            keccak256("spice-root-distinct"),
            cid,
            InferenceAttestation.ProvenanceRoute.AfirDefault,
            keccak256("afir-receipt-distinct"),
            bytes32(0),
            proverPubkeyHash
        );
        bytes memory distinctProof = _makeGroth16Proof(afirVKey, distinctPv);
        vm.prank(relayer);
        bytes32 distinctId = registry.recordAttestationWithProof(cid, distinctPv, distinctProof);
        require(distinctId != attestationId, "distinct claim must yield a distinct attestationId");
        require(registry.isAttestationVerified(distinctId), "distinct claim must verify");
        require(registry.attestationCount() == 2, "attestationCount must increment to 2 for distinct claim");
    }

    function testAcceptsZkvmGuestAbiJournalWithKeccakCidAndRejectsBlake3Cid() public {
        string memory cid = "bafk2-llama3";
        bytes32 expectedKeccakCidHash = keccak256(bytes(cid));
        // Vetor real BLAKE3("bafk2-llama3") anteriormente emitido por omninode/src/zk_prover.rs
        bytes32 legacyBlake3CidHash = 0x575e545efbe21008e69bad2a156dccab3829b1162a7397282d821b307bc823d5;
        require(expectedKeccakCidHash != legacyBlake3CidHash, "keccak256 and blake3 digests must differ");

        bytes32 inferenceRoot = keccak256("omninode-afir-v2-root");
        bytes32 proofDigest = keccak256("omninode-afir-v2-mldsa65-sig-blake3");
        bytes32 measurementDigest = bytes32(0);
        bytes32 proverPubkeyHash = keccak256("omninode-afir-v2-mldsa65-pk-blake3");

        // Layout exato de 10 palavras (320 bytes) emitido por `arkhe-zkvm-guest::InferencePublicValues::abi_encode()`.
        bytes memory guestJournal = abi.encodePacked(
            registry.INFERENCE_CLAIM_WORKLOAD_ID(),
            uint256(registry.ZKVM_JOURNAL_ABI_VERSION()),
            uint256(block.chainid),
            bytes32(uint256(uint160(address(registry)))),
            inferenceRoot,
            expectedKeccakCidHash,
            uint256(uint8(InferenceAttestation.ProvenanceRoute.AfirDefault)),
            proofDigest,
            measurementDigest,
            proverPubkeyHash
        );
        require(guestJournal.length == 320, "zkVM guest journal ABI must be exactly 320 bytes");

        bytes memory validProof = _makeGroth16Proof(afirVKey, guestJournal);
        vm.prank(relayer);
        bytes32 attestationId = registry.recordAttestationWithProof(cid, guestJournal, validProof);
        require(registry.isAttestationVerified(attestationId), "keccak256 zkVM guest journal must verify");

        // Regressão fail-closed: journal com BLAKE3(modelWeightsCid) deve reverter com ModelWeightsCidMismatch().
        bytes memory blake3Journal = abi.encodePacked(
            registry.INFERENCE_CLAIM_WORKLOAD_ID(),
            uint256(registry.ZKVM_JOURNAL_ABI_VERSION()),
            uint256(block.chainid),
            bytes32(uint256(uint160(address(registry)))),
            inferenceRoot,
            legacyBlake3CidHash,
            uint256(uint8(InferenceAttestation.ProvenanceRoute.AfirDefault)),
            proofDigest,
            measurementDigest,
            proverPubkeyHash
        );
        bytes memory blake3Proof = _makeGroth16Proof(afirVKey, blake3Journal);
        vm.prank(relayer);
        vm.expectRevert(InferenceAttestation.ModelWeightsCidMismatch.selector);
        registry.recordAttestationWithProof(cid, blake3Journal, blake3Proof);
    }
}
