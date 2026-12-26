// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {Sp1Groth16VerifyingKey} from "../Sp1Groth16VerifyingKey.sol";

interface Vm {
    function prank(address msgSender) external;
    function expectRevert(bytes4 revertSelector) external;
}

/**
 * @title ArkheZkVerifierTest
 * @notice Testes Foundry validando provas BN254 Groth16 reais do Succinct SP1
 *         diretamente contra `ArkheZkVerifier.sol` sem depender de `ZkTestHelper.sol`.
 */
contract ArkheZkVerifierTest {
    Vm internal constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Vetor áureo 1: prova BN254 Groth16 real gerada pelo SP1 (succinctlabs/sp1-contracts),
    // com o prefixo seletor de 4 bytes (`0x11b6a09d`) removido para o formato de 256 bytes
    // esperado por `ArkheZkVerifier.sol:L163`.
    bytes32 internal constant GOLDEN_SP1_VKEY_1 = 0x00562c19b1948ce8f360ee32da6b8e18b504b7d197d522085d3e74c072e0ff7d;
    bytes internal constant GOLDEN_SP1_PUBLIC_VALUES_1 =
        hex"00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000001a6d0000000000000000000000000000000000000000000000000000000000002ac2";
    bytes internal constant GOLDEN_SP1_PROOF_256_1 =
        hex"15c0a8f6b56f8226262eccb0d78ab7946001762a2a9117b0ce6626ee0f15338a164391b8e4af70b9ad5f80df72a2fd42038afc66190edd82bf1f0d752ce22ab208f5de7a1c73d97f82e989add997eca2e95af1716a5d9c03cbcec2bb477aa06d00b7de11d8465f44fc1073d49a2809a57d31ad543a3602be355ea05aedf894aa0839ad0113478bf84a25faff25306a84185c20d1320772e4769d993832626f081e432d60d8f4cb6f82f8835872aa0c3183ffe09f67d365951722c1a3debd6ae90c31023395fe16b29c3a01524447de9e22aa670c6a7cd880281ba14c642a601b0530706caf4af3644ff20a785ac0e499321f08cfc96cee48b64bfa08925ec27c";

    // Vetor áureo 2: prova BN254 Groth16 real gerada pelo SP1 (succinctlabs/sp1-project-template),
    // com prefixo seletor `0x11b6a09d` removido para 256 bytes.
    bytes32 internal constant GOLDEN_SP1_VKEY_2 = 0x00b51cef3572d1a49ae7f4a332221cab31cdb72b131dbf28fb6ab26e15458fe2;
    bytes internal constant GOLDEN_SP1_PUBLIC_VALUES_2 =
        hex"00000000000000000000000000000000000000000000000000000000000000140000000000000000000000000000000000000000000000000000000000001a6d0000000000000000000000000000000000000000000000000000000000002ac2";
    bytes internal constant GOLDEN_SP1_PROOF_256_2 =
        hex"07727e8889e440a3a4fe6b3cc7e438d232daa177c762d3267ada247e165b06ca1beaf42fbaaa7676caf3dd978af6c1b7b64968f67f41e3d356790a09337566d81122aa6904fd105ff2a499c1f3264a3f55e740cda6521be1877225f4073f7a4a22fe10987f12d67a145738de4e301bb8e37347556bead5bb003ce32653ffae5a281be092e26c9d16eb569b3592eb766b0197fe05d359952a05958b2596239f061333369ab1d6576f80e965d0e3d8f1d3a74722e794e72199c3dee91bff8f3a5e087ac3fac78f5372befa133b94764b43c4c88ee4f3fc0495e52c74ad5a6d2c18008e6740d0aad32976971c95db159fb37d4f8428d7c5abe658a58d516acd664c";

    // `programVKey` determinístico do ELF `arkhe-zkvm-guest` (SP1 v5.2.4).
    bytes32 internal constant ARKHE_GUEST_PROGRAM_VKEY =
        0x00c83eb086de1f642f5e80d86ec4b0e6e5a5cd314be6241f6ab6d124318bdc8a;

    ArkheZkVerifier internal verifier;
    ArkheZkVerifier internal verifierV5;
    address internal gov = address(0x6001);
    address internal attacker = address(0xBAD);

    // Pinned RISC Zero 3.1.0 image_id of p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf
    bytes32 internal constant GOLDEN_P2P_IMAGE_ID = 0x3f52c1aa0f23ce1026da5a1b4a0d1e22b964c19ad3f6b8bc760f25c3332369c6;

    // Exact ReceiptClaim::ok(GOLDEN_P2P_IMAGE_ID, "arkhe-p2p-golden-risc0-journal-v1").digest()
    // computed by risc0-zkvm 3.1.0 in arkhe-zkvm-prover integration tests.
    bytes32 internal constant GOLDEN_RECEIPT_CLAIM_DIGEST =
        0xbca3acd7f5ddffa8db9862bee6e74c9f62338a759c75383c4fe64fe90ffa11f9;

    function setUp() public {
        verifier = new ArkheZkVerifier(gov, Sp1Groth16VerifyingKey.sp1V4VerifyingKey());
        verifierV5 = new ArkheZkVerifier(gov, Sp1Groth16VerifyingKey.sp1V5VerifyingKey());
    }

    function testVerifyGoldenSp1Groth16Proof1UnderGasLimit() public view {
        require(GOLDEN_SP1_PROOF_256_1.length == 256, "golden proof 1 must be 256 bytes");

        uint256 gasBefore = gasleft();
        bool ok = verifier.verifyProof(GOLDEN_SP1_VKEY_1, GOLDEN_SP1_PUBLIC_VALUES_1, GOLDEN_SP1_PROOF_256_1);
        uint256 gasUsed = gasBefore - gasleft();

        require(ok, "golden SP1 Groth16 proof 1 must verify against ArkheZkVerifier");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");
    }

    function testVerifyGoldenSp1Groth16Proof2UnderGasLimit() public view {
        require(GOLDEN_SP1_PROOF_256_2.length == 256, "golden proof 2 must be 256 bytes");

        uint256 gasBefore = gasleft();
        bool ok = verifier.verifyProof(GOLDEN_SP1_VKEY_2, GOLDEN_SP1_PUBLIC_VALUES_2, GOLDEN_SP1_PROOF_256_2);
        uint256 gasUsed = gasBefore - gasleft();

        require(ok, "golden SP1 Groth16 proof 2 must verify against ArkheZkVerifier");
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

    function testRejectsForgedProofTamperedValuesAndUnstrippedPrefix() public view {
        // Valores públicos adulterados devem falhar
        bytes memory tamperedValues = abi.encode(uint256(20), uint256(6765), uint256(10947));
        require(
            !verifier.verifyProof(GOLDEN_SP1_VKEY_1, tamperedValues, GOLDEN_SP1_PROOF_256_1),
            "tampered public values must fail"
        );

        // programVKey divergente deve falhar
        require(
            !verifier.verifyProof(GOLDEN_SP1_VKEY_2, GOLDEN_SP1_PUBLIC_VALUES_1, GOLDEN_SP1_PROOF_256_1),
            "wrong vkey must fail"
        );

        // Prova SP1 de 260 bytes (sem remoção do prefixo de 4 bytes) deve falhar em ArkheZkVerifier
        bytes memory prefixedProof = abi.encodePacked(bytes4(0x11b6a09d), GOLDEN_SP1_PROOF_256_1);
        require(prefixedProof.length == 260, "prefixed proof must be 260 bytes");
        require(
            !verifier.verifyProof(GOLDEN_SP1_VKEY_1, GOLDEN_SP1_PUBLIC_VALUES_1, prefixedProof),
            "unstripped 260-byte SP1 proof must fail"
        );

        // Prova v4 submetida contra VK v5.0.0 deve falhar
        require(
            !verifierV5.verifyProof(GOLDEN_SP1_VKEY_1, GOLDEN_SP1_PUBLIC_VALUES_1, GOLDEN_SP1_PROOF_256_1),
            "v4 proof must not verify against SP1 v5.0.0 verifying key"
        );

        // Prova truncada
        bytes memory shortProof = new bytes(128);
        require(
            !verifier.verifyProof(GOLDEN_SP1_VKEY_1, GOLDEN_SP1_PUBLIC_VALUES_1, shortProof), "short proof must fail"
        );

        // Prova zerada
        bytes memory zeroProof = new bytes(256);
        require(!verifier.verifyProof(GOLDEN_SP1_VKEY_1, GOLDEN_SP1_PUBLIC_VALUES_1, zeroProof), "zero proof must fail");
    }

    function testVersionedVKeyRotationRestrictedToGovernance() public {
        bytes32 programId = keccak256("ARKHE_BFT_GOVERNANCE");
        bytes32 v1 = GOLDEN_SP1_VKEY_1;
        bytes32 v2 = ARKHE_GUEST_PROGRAM_VKEY;

        vm.prank(attacker);
        vm.expectRevert(ArkheZkVerifier.UnauthorizedGovernance.selector);
        verifierV5.rotateProgramVKey(programId, v1);

        vm.prank(gov);
        verifierV5.rotateProgramVKey(programId, v1);
        require(verifierV5.activeVKeys(programId) == v1, "v1 active");
        require(verifierV5.vkeyVersions(programId) == 1, "version 1");
        require(verifierV5.versionedVKeys(programId, 1) == v1, "v1 stored");

        vm.prank(gov);
        verifierV5.rotateProgramVKey(programId, v2);
        require(verifierV5.activeVKeys(programId) == v2, "v2 active");
        require(verifierV5.vkeyVersions(programId) == 2, "version 2");
        require(verifierV5.versionedVKeys(programId, 2) == v2, "v2 stored");
    }

    function testConstructorRejectsZeroVerifyingKeyPoints() public {
        ArkheZkVerifier.VerifyingKey memory baseVk = verifier.risc0VerifyingKey();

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

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[start + i];
        }
    }
}
