// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

contract ArkheZkVerifierTest is ZkTestHelper {
    ArkheZkVerifier internal prodV31Verifier;
    ArkheZkVerifier internal testVerifier;
    address internal gov = address(0x6001);
    address internal attacker = address(0xBAD);

    function setUp() public {
        testVerifier = new ArkheZkVerifier(gov, _testVerifyingKey());

        ArkheZkVerifier.VerifyingKey memory v31Vk = testVerifier.productionVerifyingKey(
            testVerifier.RISC0_V3_1_CONTROL_ROOT(),
            testVerifier.RISC0_V3_1_BN254_CONTROL_ID()
        );
        prodV31Verifier = new ArkheZkVerifier(gov, v31Vk);
    }

    function testProductionSelectorMatchesRiscZeroV3_1() public view {
        require(prodV31Verifier.SELECTOR() == bytes4(0xe71e6620), "RISC Zero v3.1 selector mismatch");
    }

    function testVerifyGoldenRiscZeroGroth16ProofAndGasUnderLimit() public view {
        uint256 gasBefore = gasleft();
        bool ok = prodV31Verifier.verifyProof(
            GOLDEN_RISC0_IMAGE_ID,
            GOLDEN_RISC0_JOURNAL,
            GOLDEN_RISC0_SEAL
        );
        uint256 gasUsed = gasBefore - gasleft();

        require(ok, "golden RISC Zero v3.1 BN254 Groth16 proof must verify against production VK");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");
    }

    function testProductionVerifierRejectsTamperedJournalWrongImageIdAndMalformedSeals()
        public
        view
    {
        // Tampered public values (journal)
        bytes memory tamperedJournal = hex"6a75737420612073696d706c652072656365697075";
        require(
            !prodV31Verifier.verifyProof(GOLDEN_RISC0_IMAGE_ID, tamperedJournal, GOLDEN_RISC0_SEAL),
            "tampered publicValues must fail"
        );

        // Wrong image_id (programVKey)
        bytes32 wrongImageId = GOLDEN_RISC0_IMAGE_ID ^ bytes32(uint256(1));
        require(
            !prodV31Verifier.verifyProof(wrongImageId, GOLDEN_RISC0_JOURNAL, GOLDEN_RISC0_SEAL),
            "wrong image_id must fail"
        );

        // Wrong 4-byte selector
        bytes memory wrongSelectorSeal = GOLDEN_RISC0_SEAL;
        wrongSelectorSeal[0] ^= bytes1(0xff);
        require(
            !prodV31Verifier.verifyProof(
                GOLDEN_RISC0_IMAGE_ID,
                GOLDEN_RISC0_JOURNAL,
                wrongSelectorSeal
            ),
            "wrong selector must fail"
        );

        // Tampered Groth16 proof byte
        bytes memory tamperedSeal = GOLDEN_RISC0_SEAL;
        tamperedSeal[4] ^= bytes1(0x01);
        require(
            !prodV31Verifier.verifyProof(GOLDEN_RISC0_IMAGE_ID, GOLDEN_RISC0_JOURNAL, tamperedSeal),
            "tampered Groth16 proof must fail"
        );

        // Truncated seal (256 bytes without 4-byte selector)
        bytes memory shortSeal = new bytes(256);
        require(
            !prodV31Verifier.verifyProof(GOLDEN_RISC0_IMAGE_ID, GOLDEN_RISC0_JOURNAL, shortSeal),
            "256-byte seal without selector must fail"
        );

        // Zeroed 260-byte seal with valid selector
        bytes memory zeroSeal = abi.encodePacked(prodV31Verifier.SELECTOR(), new bytes(256));
        require(
            !prodV31Verifier.verifyProof(GOLDEN_RISC0_IMAGE_ID, GOLDEN_RISC0_JOURNAL, zeroSeal),
            "zeroed Groth16 seal must fail"
        );
    }

    function testVerifySyntheticRiscZeroSealAndGasUnderLimit() public view {
        bytes32 imageId = _vkey("arkhe-settlement-v2");
        bytes memory publicValues = abi.encode(uint256(31337), bytes32(uint256(42)), uint64(7));
        bytes memory seal = _makeGroth16Proof(testVerifier, imageId, publicValues);

        uint256 gasBefore = gasleft();
        bool ok = testVerifier.verifyProof(imageId, publicValues, seal);
        uint256 gasUsed = gasBefore - gasleft();

        require(ok, "valid synthetic 260-byte seal must verify");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");
    }

    function testVersionedVKeyRotationRestrictedToGovernance() public {
        bytes32 programId = keccak256("ARKHE_BFT_GOVERNANCE");
        bytes32 v1 = _vkey("bft-v1");
        bytes32 v2 = _vkey("bft-v2");

        vm.prank(attacker);
        vm.expectRevert(ArkheZkVerifier.UnauthorizedGovernance.selector);
        prodV31Verifier.rotateProgramVKey(programId, v1);

        vm.prank(gov);
        prodV31Verifier.rotateProgramVKey(programId, v1);
        require(prodV31Verifier.activeVKeys(programId) == v1, "v1 active");
        require(prodV31Verifier.vkeyVersions(programId) == 1, "version 1");
        require(prodV31Verifier.versionedVKeys(programId, 1) == v1, "v1 stored");

        vm.prank(gov);
        prodV31Verifier.rotateProgramVKey(programId, v2);
        require(prodV31Verifier.activeVKeys(programId) == v2, "v2 active");
        require(prodV31Verifier.vkeyVersions(programId) == 2, "version 2");
        require(prodV31Verifier.versionedVKeys(programId, 2) == v2, "v2 stored");
    }
}
