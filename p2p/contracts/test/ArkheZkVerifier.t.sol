// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

contract ArkheZkVerifierTest is ZkTestHelper {
    ArkheZkVerifier internal verifier;
    address internal gov = address(0x6001);
    address internal attacker = address(0xBAD);

    function setUp() public {
        verifier = new ArkheZkVerifier(gov, _testVerifyingKey());
    }

    function testVerifyValidGroth16ProofAndGasUnderLimit() public view {
        bytes32 vkey = _vkey("arkhe-settlement-v1");
        bytes memory publicValues = abi.encode(uint256(1), bytes32(uint256(42)), uint64(7));
        bytes memory proof = _makeGroth16Proof(vkey, publicValues);

        uint256 gasBefore = gasleft();
        bool ok = verifier.verifyProof(vkey, publicValues, proof);
        uint256 gasUsed = gasBefore - gasleft();

        require(ok, "valid Groth16 proof must verify");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");
    }

    function testRejectsForgedProofAndTamperedPublicValues() public view {
        bytes32 vkey = _vkey("arkhe-settlement-v1");
        bytes memory publicValues = abi.encode(uint256(1), bytes32(uint256(42)), uint64(7));
        bytes memory proof = _makeGroth16Proof(vkey, publicValues);

        // Tamper with public values
        bytes memory tamperedValues = abi.encode(uint256(1), bytes32(uint256(42)), uint64(8));
        require(!verifier.verifyProof(vkey, tamperedValues, proof), "tampered public values must fail");

        // Wrong vkey
        bytes32 wrongVKey = _vkey("arkhe-other-v1");
        require(!verifier.verifyProof(wrongVKey, publicValues, proof), "wrong vkey must fail");

        // Truncated proof
        bytes memory shortProof = new bytes(128);
        require(!verifier.verifyProof(vkey, publicValues, shortProof), "short proof must fail");

        // Zeroed proof
        bytes memory zeroProof = new bytes(256);
        require(!verifier.verifyProof(vkey, publicValues, zeroProof), "zero proof must fail");
    }

    function testVersionedVKeyRotationRestrictedToGovernance() public {
        bytes32 programId = keccak256("ARKHE_BFT_GOVERNANCE");
        bytes32 v1 = _vkey("bft-v1");
        bytes32 v2 = _vkey("bft-v2");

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
}
