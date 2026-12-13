// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

contract ArkheZkVerifierTest is ZkTestHelper {
    ArkheZkVerifier internal verifier;
    address internal gov = address(0x6001);
    address internal attacker = address(0xBAD);

    // Pinned RISC Zero 3.1.0 image_id of p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf
    bytes32 internal constant GOLDEN_P2P_IMAGE_ID =
        0x3f52c1aa0f23ce1026da5a1b4a0d1e22b964c19ad3f6b8bc760f25c3332369c6;

    // Exact ReceiptClaim::ok(GOLDEN_P2P_IMAGE_ID, "arkhe-p2p-golden-risc0-journal-v1").digest()
    // computed by risc0-zkvm 3.1.0 in arkhe-zkvm-prover integration tests.
    bytes32 internal constant GOLDEN_RECEIPT_CLAIM_DIGEST =
        0xbca3acd7f5ddffa8db9862bee6e74c9f62338a759c75383c4fe64fe90ffa11f9;

    function setUp() public {
        verifier = new ArkheZkVerifier(gov, _testVerifyingKey());
    }

    function testRisc0VerifyingKeyDeploymentAndGoldenReceiptClaimDigest() public {
        ArkheZkVerifier risc0Verifier = new ArkheZkVerifier(gov, verifier.risc0VerifyingKey());
        require(risc0Verifier.selector() == risc0Verifier.RISC0_SELECTOR(), "selector mismatch");
        require(
            risc0Verifier.controlRoot() == risc0Verifier.RISC0_ALLOWED_CONTROL_ROOT(),
            "controlRoot mismatch"
        );
        require(
            risc0Verifier.bn254ControlId() == risc0Verifier.RISC0_BN254_CONTROL_ID(),
            "bn254ControlId mismatch"
        );

        bytes memory goldenJournal = bytes("arkhe-p2p-golden-risc0-journal-v1");
        bytes32 computedClaim =
            risc0Verifier.computeClaimDigest(GOLDEN_P2P_IMAGE_ID, sha256(goldenJournal));
        require(
            computedClaim == GOLDEN_RECEIPT_CLAIM_DIGEST,
            "Solidity ReceiptClaim digest must match risc0-zkvm 3.1.0 byte-for-byte"
        );

        // Forged proof against real RISC Zero 3.1.0 ceremony verifying key must be rejected.
        bytes memory forged = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, goldenJournal);
        require(
            !risc0Verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, goldenJournal, forged),
            "forged proof must fail against real RISC Zero verifying key"
        );
    }

    function testVerifyValidGroth16ProofAndGasUnderLimit() public view {
        bytes memory publicValues = abi.encode(uint256(1), bytes32(uint256(42)), uint64(7));
        bytes memory proof = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, publicValues);
        require(proof.length == 260, "canonical RISC Zero seal must be 260 bytes");

        uint256 gasBefore = gasleft();
        bool ok = verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, publicValues, proof);
        uint256 gasUsed = gasBefore - gasleft();

        require(ok, "valid canonical RISC Zero Groth16 proof must verify");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");

        // Raw 256-byte seal (without 4-byte selector) must also verify under 350k gas.
        bytes memory rawSeal = new bytes(256);
        for (uint256 i = 0; i < 256; i++) {
            rawSeal[i] = proof[i + 4];
        }
        uint256 rawGasBefore = gasleft();
        bool rawOk = verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, publicValues, rawSeal);
        uint256 rawGasUsed = rawGasBefore - gasleft();
        require(rawOk, "valid 256-byte raw Groth16 seal must verify");
        require(rawGasUsed < 350_000, "raw SNARK verification gas must stay below 350k");
    }

    function testRejectsForgedProofAndTamperedPublicValues() public view {
        bytes memory publicValues = abi.encode(uint256(1), bytes32(uint256(42)), uint64(7));
        bytes memory proof = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, publicValues);

        // Tamper with public values
        bytes memory tamperedValues = abi.encode(uint256(1), bytes32(uint256(42)), uint64(8));
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, tamperedValues, proof),
            "tampered public values must fail"
        );

        // Wrong image_id
        bytes32 wrongVKey = _vkey("arkhe-other-v1");
        require(
            !verifier.verifyProof(wrongVKey, publicValues, proof),
            "wrong image_id must fail"
        );

        // Wrong 4-byte RISC Zero selector
        bytes memory badSelector = bytes.concat(bytes4(0xdeadbeef), _slice(proof, 4, 256));
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, publicValues, badSelector),
            "wrong selector must fail"
        );

        // Flip 1 bit in proof bytes
        bytes memory flippedProof = bytes.concat(proof);
        flippedProof[10] ^= 0x01;
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, publicValues, flippedProof),
            "forged proof must fail"
        );

        // Truncated proof
        bytes memory shortProof = new bytes(128);
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, publicValues, shortProof),
            "short proof must fail"
        );

        // Zeroed proof
        bytes memory zeroProof = new bytes(260);
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, publicValues, zeroProof),
            "zero proof must fail"
        );
    }

    function testVersionedVKeyRotationRestrictedToGovernance() public {
        bytes32 programId = keccak256("ARKHE_BFT_GOVERNANCE");
        bytes32 v1 = GOLDEN_P2P_IMAGE_ID;
        // Full 256-bit SHA-256 RISC Zero image_id >= SNARK_SCALAR_FIELD must be accepted.
        bytes32 v2 = 0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff01;

        vm.prank(attacker);
        vm.expectRevert(ArkheZkVerifier.UnauthorizedGovernance.selector);
        verifier.rotateProgramVKey(programId, v1);

        vm.prank(gov);
        verifier.rotateProgramVKey(programId, v1);
        require(verifier.activeVKeys(programId) == v1, "v1 active");
        require(verifier.vkeyVersions(programId) == 1, "version 1");
        require(verifier.versionedVKeys(programId, 1) == v1, "v1 stored");

        vm.prank(gov);
        verifier.rotateProgramVKey(programId, v2);
        require(verifier.activeVKeys(programId) == v2, "v2 active");
        require(verifier.vkeyVersions(programId) == 2, "version 2");
        require(verifier.versionedVKeys(programId, 2) == v2, "v2 stored");
    }

    function _slice(bytes memory data, uint256 start, uint256 len)
        internal
        pure
        returns (bytes memory out)
    {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[start + i];
        }
    }
}
