// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier, Risc0Groth16VerifyingKey} from "../ArkheZkVerifier.sol";
import {DeployArkheZkVerifier} from "../script/DeployArkheZkVerifier.s.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

interface VmEnv {
    function setEnv(string calldata name, string calldata value) external;
}

/**
 * @title ArkheZkVerifierTest
 * @notice Suíte Foundry que valida o alinhamento canônico de `ArkheZkVerifier.sol`
 *         com RISC Zero 3.1.0 (`risc0-groth16 3.0.6`), guarda fail-closed do construtor,
 *         verificação de provas BN254 Groth16 (260 e 256 bytes) sob 350k gas e integração
 *         com o script de implantação `DeployArkheZkVerifier.s.sol`.
 */
contract ArkheZkVerifierTest is ZkTestHelper {
    VmEnv internal constant vmEnv = VmEnv(address(vm));

    ArkheZkVerifier internal verifier;
    ArkheZkVerifier internal canonicalVerifier;
    address internal gov = address(0x6001);
    address internal attacker = address(0xBAD);

    // Pinned RISC Zero 3.1.0 image_id de p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf
    bytes32 internal constant GOLDEN_P2P_IMAGE_ID = 0x3f52c1aa0f23ce1026da5a1b4a0d1e22b964c19ad3f6b8bc760f25c3332369c6;

    // ReceiptClaim::ok(GOLDEN_P2P_IMAGE_ID, sha256("arkhe-p2p-golden-risc0-journal-v1")).digest()
    // calculado pelo risc0-zkvm 3.1.0 nos testes de integração do arkhe-zkvm-prover.
    bytes32 internal constant GOLDEN_RECEIPT_CLAIM_DIGEST =
        0xbca3acd7f5ddffa8db9862bee6e74c9f62338a759c75383c4fe64fe90ffa11f9;

    bytes internal constant GOLDEN_JOURNAL = bytes("arkhe-p2p-golden-risc0-journal-v1");

    function setUp() public {
        verifier = new ArkheZkVerifier(gov, _testVerifyingKey());
        canonicalVerifier = new ArkheZkVerifier(gov, Risc0Groth16VerifyingKey.verifyingKey());
    }

    function testCanonicalRisc0ClaimDigestMatchesGoldenVector() public view {
        require(
            canonicalVerifier.controlRoot() == canonicalVerifier.RISC0_ALLOWED_CONTROL_ROOT(),
            "canonical controlRoot mismatch"
        );
        require(
            canonicalVerifier.bn254ControlId() == canonicalVerifier.RISC0_BN254_CONTROL_ID(),
            "canonical bn254ControlId mismatch"
        );
        require(canonicalVerifier.selector() == canonicalVerifier.RISC0_SELECTOR(), "canonical selector mismatch");

        bytes32 computed = canonicalVerifier.computeClaimDigest(GOLDEN_P2P_IMAGE_ID, sha256(GOLDEN_JOURNAL));
        require(computed == GOLDEN_RECEIPT_CLAIM_DIGEST, "RISC Zero ReceiptClaim digest mismatch");
    }

    function testVerifyCanonical260ByteAndRaw256ByteSealsUnderGasLimit() public view {
        bytes memory proof = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL);
        require(proof.length == 260, "canonical seal must be 260 bytes");
        require(
            bytes4(_slice(proof, 0, 4)) == verifier.RISC0_SELECTOR(),
            "canonical seal selector must match RISC0_SELECTOR"
        );

        uint256 gasBefore = gasleft();
        bool ok = verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, proof);
        uint256 gasUsed = gasBefore - gasleft();
        require(ok, "valid 260-byte canonical Groth16 seal must verify");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");

        bytes memory rawSeal = _slice(proof, 4, 256);
        uint256 rawGasBefore = gasleft();
        bool rawOk = verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, rawSeal);
        uint256 rawGasUsed = rawGasBefore - gasleft();
        require(rawOk, "valid 256-byte raw Groth16 seal must verify");
        require(rawGasUsed < 350_000, "raw SNARK verification gas must stay below 350k");
    }

    function testRejectsTamperedValuesInvalidSelectorZeroPointsAndTruncatedProof() public view {
        bytes memory validProof = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL);
        bytes memory rawSeal = _slice(validProof, 4, 256);

        // Journal adulterado deve falhar
        bytes memory tamperedJournal = bytes("arkhe-p2p-golden-risc0-journal-v2");
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, tamperedJournal, validProof), "tampered public values must fail"
        );

        // programVKey divergente deve falhar
        bytes32 wrongImageId = _vkey("arkhe-p2p-other-guest-v1");
        require(!verifier.verifyProof(wrongImageId, GOLDEN_JOURNAL, validProof), "wrong programVKey must fail");

        // programVKey zerado deve falhar
        require(!verifier.verifyProof(bytes32(0), GOLDEN_JOURNAL, validProof), "zero programVKey must fail");

        // Seletor de 4 bytes inválido deve falhar
        bytes memory badSelectorProof = abi.encodePacked(bytes4(0xdeadbeef), rawSeal);
        require(badSelectorProof.length == 260, "bad selector proof must be 260 bytes");
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, badSelectorProof), "invalid selector must fail"
        );

        // Prova truncada deve falhar
        bytes memory shortProof = new bytes(128);
        require(!verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, shortProof), "short proof must fail");

        // Prova zerada (pontos identidade A e C) deve falhar
        bytes memory zeroRawProof = new bytes(256);
        require(!verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, zeroRawProof), "zero raw proof must fail");

        bytes memory zeroPrefixedProof = abi.encodePacked(verifier.RISC0_SELECTOR(), zeroRawProof);
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, zeroPrefixedProof),
            "zero prefixed proof must fail"
        );
    }

    function testConstructorRejectsZeroVerifyingKeyPoints() public {
        ArkheZkVerifier.VerifyingKey memory baseVk = canonicalVerifier.risc0VerifyingKey();

        ArkheZkVerifier.VerifyingKey memory zeroRoot = baseVk;
        zeroRoot.controlRoot = bytes32(0);
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroRoot);

        ArkheZkVerifier.VerifyingKey memory zeroControlId = baseVk;
        zeroControlId.bn254ControlId = bytes32(0);
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroControlId);

        ArkheZkVerifier.VerifyingKey memory zeroSelector = baseVk;
        zeroSelector.selector = bytes4(0);
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroSelector);

        ArkheZkVerifier.VerifyingKey memory zeroAlpha = baseVk;
        zeroAlpha.alpha1 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroAlpha);

        ArkheZkVerifier.VerifyingKey memory zeroIc0 = baseVk;
        zeroIc0.ic0 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroIc0);

        ArkheZkVerifier.VerifyingKey memory zeroIc1 = baseVk;
        zeroIc1.ic1 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroIc1);

        ArkheZkVerifier.VerifyingKey memory zeroIc2 = baseVk;
        zeroIc2.ic2 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroIc2);

        ArkheZkVerifier.VerifyingKey memory zeroIc3 = baseVk;
        zeroIc3.ic3 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroIc3);

        ArkheZkVerifier.VerifyingKey memory zeroIc4 = baseVk;
        zeroIc4.ic4 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroIc4);

        ArkheZkVerifier.VerifyingKey memory zeroIc5 = baseVk;
        zeroIc5.ic5 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, zeroIc5);
    }

    function testDeployScriptProducesValidRisc0Verifier() public {
        DeployArkheZkVerifier deployScript = new DeployArkheZkVerifier();
        require(
            deployScript.DEFAULT_ARKHE_GUEST_VKEY() == GOLDEN_P2P_IMAGE_ID,
            "deploy script default guest vkey must match PINNED_GUEST_IMAGE_ID"
        );

        vmEnv.setEnv("ARKHE_ZK_GOVERNANCE", "0x0000000000000000000000000000000000006001");
        ArkheZkVerifier deployed = deployScript.run();

        require(deployed.governance() == gov, "deployed governance mismatch");
        require(
            deployed.controlRoot() == deployed.RISC0_ALLOWED_CONTROL_ROOT(), "deployed controlRoot must match RISC0"
        );
        require(
            deployed.bn254ControlId() == deployed.RISC0_BN254_CONTROL_ID(), "deployed bn254ControlId must match RISC0"
        );
        require(deployed.selector() == deployed.RISC0_SELECTOR(), "deployed selector must match RISC0");
        require(
            deployed.computeClaimDigest(GOLDEN_P2P_IMAGE_ID, sha256(GOLDEN_JOURNAL)) == GOLDEN_RECEIPT_CLAIM_DIGEST,
            "deployed verifier computeClaimDigest mismatch"
        );
    }

    function testVersionedVKeyRotationRestrictedToGovernance() public {
        bytes32 programId = keccak256("ARKHE_BFT_GOVERNANCE");
        bytes32 v1 = _vkey("arkhe-p2p-guest-v1");
        bytes32 v2 = GOLDEN_P2P_IMAGE_ID;

        vm.prank(attacker);
        vm.expectRevert(ArkheZkVerifier.UnauthorizedGovernance.selector);
        canonicalVerifier.rotateProgramVKey(programId, v1);

        vm.prank(gov);
        canonicalVerifier.rotateProgramVKey(programId, v1);
        require(canonicalVerifier.activeVKeys(programId) == v1, "v1 active");
        require(canonicalVerifier.vkeyVersions(programId) == 1, "version 1");
        require(canonicalVerifier.versionedVKeys(programId, 1) == v1, "v1 stored");

        vm.prank(gov);
        canonicalVerifier.rotateProgramVKey(programId, v2);
        require(canonicalVerifier.activeVKeys(programId) == v2, "v2 active");
        require(canonicalVerifier.vkeyVersions(programId) == 2, "version 2");
        require(canonicalVerifier.versionedVKeys(programId, 2) == v2, "v2 stored");
    }

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[start + i];
        }
    }
}
