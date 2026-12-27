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
 *         com RISC Zero 3.1.0 (`risc0-groth16 3.0.6`), guarda fail-closed do construtor
 *         contra pontos G1/G2 zerados ou fora de `PRIME_Q`, verificação de provas BN254
 *         Groth16 (260 e 256 bytes) sob 350k gas e integração com `DeployArkheZkVerifier.s.sol`.
 */
contract ArkheZkVerifierTest is ZkTestHelper {
    VmEnv internal constant vmEnv = VmEnv(address(vm));

    ArkheZkVerifier internal verifier;
    ArkheZkVerifier internal risc0Verifier;
    address internal gov = address(0x6001);
    address internal attacker = address(0xBAD);

    // `image_id` fixado do ELF RISC Zero 3.1.0 em `p2p/crates/common/arkhe-zkvm-guest/elf/arkhe-zkvm-guest.elf`.
    bytes32 internal constant GOLDEN_P2P_IMAGE_ID = 0x3a6c8d2669d4183c1ec1678893a6cc9a53c13f6611b0f69444472773afec22db;

    // `ReceiptClaim::ok(GOLDEN_P2P_IMAGE_ID, sha256("arkhe-p2p-golden-risc0-journal-v1")).digest()`
    // calculado pelo `risc0-zkvm 3.1.0` nos testes de integração do `arkhe-zkvm-prover`.
    bytes32 internal constant GOLDEN_RECEIPT_CLAIM_DIGEST =
        0x3e5b8c4048e80153157b563bcb153a120413242d2720287e44e40406f9197fe6;

    bytes internal constant GOLDEN_JOURNAL = bytes("arkhe-p2p-golden-risc0-journal-v1");

    function setUp() public {
        verifier = new ArkheZkVerifier(gov, _testVerifyingKey());
        risc0Verifier = new ArkheZkVerifier(gov, Risc0Groth16VerifyingKey.verifyingKey());
    }

    function testConstructorRejectsZeroVerifyingKeyPoints() public {
        ArkheZkVerifier.VerifyingKey memory baseVk = Risc0Groth16VerifyingKey.verifyingKey();

        // Governança zero deve falhar com ZeroAddress.
        vm.expectRevert(ArkheZkVerifier.ZeroAddress.selector);
        new ArkheZkVerifier(address(0), baseVk);

        // Metadados zerados devem falhar fail-closed.
        ArkheZkVerifier.VerifyingKey memory vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.controlRoot = bytes32(0);
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.bn254ControlId = bytes32(0);
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.selector = bytes4(0);
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        // Pontos G1 (0, 0) devem falhar fail-closed.
        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.alpha1 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.ic0 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.ic1 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.ic2 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.ic3 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.ic4 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.ic5 = [uint256(0), uint256(0)];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        // Pontos G2 (0, 0, 0, 0) e coordenadas >= PRIME_Q devem falhar fail-closed.
        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.beta2 = [[uint256(0), uint256(0)], [uint256(0), uint256(0)]];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.gamma2 = [[uint256(0), uint256(0)], [uint256(0), uint256(0)]];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.delta2 = [[uint256(0), uint256(0)], [uint256(0), uint256(0)]];
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);

        vk = Risc0Groth16VerifyingKey.verifyingKey();
        vk.delta2[0][0] = verifier.PRIME_Q();
        vm.expectRevert(ArkheZkVerifier.InvalidVerifyingKey.selector);
        new ArkheZkVerifier(gov, vk);
    }

    function testDeployScriptProducesValidRisc0Verifier() public {
        DeployArkheZkVerifier deployScript = new DeployArkheZkVerifier();
        require(
            deployScript.DEFAULT_ARKHE_GUEST_VKEY() == GOLDEN_P2P_IMAGE_ID,
            "deploy script default guest vkey must match PINNED_GUEST_IMAGE_ID"
        );

        ArkheZkVerifier deployed = deployScript.deploy(address(deployScript), deployScript.DEFAULT_ARKHE_GUEST_VKEY());

        require(deployed.controlRoot() == deployed.RISC0_ALLOWED_CONTROL_ROOT(), "controlRoot must match RISC0 3.1.0");
        require(deployed.bn254ControlId() == deployed.RISC0_BN254_CONTROL_ID(), "bn254ControlId must match RISC0 3.1.0");
        require(deployed.selector() == deployed.RISC0_SELECTOR(), "selector must match 0xe71e6620");
        require(
            deployed.computeClaimDigest(GOLDEN_P2P_IMAGE_ID, sha256(GOLDEN_JOURNAL)) == GOLDEN_RECEIPT_CLAIM_DIGEST,
            "deployed verifier claim digest must match golden RISC0 vector"
        );
        require(
            deployed.activeVKeys(deployScript.PROGRAM_SETTLEMENT()) == GOLDEN_P2P_IMAGE_ID,
            "settlement program vkey must be rotated"
        );
        require(
            deployed.activeVKeys(deployScript.PROGRAM_BFT_GOVERNANCE()) == GOLDEN_P2P_IMAGE_ID,
            "bft governance program vkey must be rotated"
        );
        require(
            deployed.activeVKeys(deployScript.PROGRAM_INFERENCE()) == GOLDEN_P2P_IMAGE_ID,
            "inference program vkey must be rotated"
        );

        vmEnv.setEnv("ARKHE_ZK_GOVERNANCE", "0x0000000000000000000000000000000000006001");
        ArkheZkVerifier deployedViaRun = deployScript.run();
        require(deployedViaRun.governance() == gov, "deployed governance mismatch");
        require(
            deployedViaRun.controlRoot() == deployedViaRun.RISC0_ALLOWED_CONTROL_ROOT(),
            "deployed controlRoot must match RISC0"
        );
        require(
            deployedViaRun.bn254ControlId() == deployedViaRun.RISC0_BN254_CONTROL_ID(),
            "deployed bn254ControlId must match RISC0"
        );
        require(deployedViaRun.selector() == deployedViaRun.RISC0_SELECTOR(), "deployed selector must match RISC0");
    }

    function testVerifyRisc0Canonical260AndRaw256SealUnderGasLimit() public view {
        bytes memory seal260 = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL);
        require(seal260.length == 260, "canonical RISC0 seal must be 260 bytes");
        require(bytes4(_slice(seal260, 0, 4)) == verifier.RISC0_SELECTOR(), "selector must be 0xe71e6620");

        uint256 gasBefore = gasleft();
        bool ok = verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, seal260);
        uint256 gasUsed = gasBefore - gasleft();
        require(ok, "valid 260-byte canonical RISC0 Groth16 seal must verify");
        require(gasUsed < 350_000, "SNARK verification gas must stay below 350k");

        // Selo bruto de 256 bytes (sem o seletor de 4 bytes) também deve verificar abaixo de 350k gas.
        bytes memory rawSeal = _slice(seal260, 4, 256);
        uint256 rawGasBefore = gasleft();
        bool rawOk = verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, rawSeal);
        uint256 rawGasUsed = rawGasBefore - gasleft();
        require(rawOk, "valid 256-byte raw Groth16 seal must verify");
        require(rawGasUsed < 350_000, "raw SNARK verification gas must stay below 350k");
    }

    function testComputeClaimDigestMatchesGoldenRisc0Vector() public view {
        require(
            risc0Verifier.controlRoot() == risc0Verifier.RISC0_ALLOWED_CONTROL_ROOT(),
            "canonical controlRoot mismatch"
        );
        require(
            risc0Verifier.bn254ControlId() == risc0Verifier.RISC0_BN254_CONTROL_ID(),
            "canonical bn254ControlId mismatch"
        );
        require(risc0Verifier.selector() == risc0Verifier.RISC0_SELECTOR(), "canonical selector mismatch");
        require(risc0Verifier.selector() == bytes4(0xe71e6620), "selector must be 0xe71e6620");

        bytes32 digest = risc0Verifier.computeClaimDigest(GOLDEN_P2P_IMAGE_ID, sha256(GOLDEN_JOURNAL));
        require(digest == GOLDEN_RECEIPT_CLAIM_DIGEST, "claimDigest must match risc0-zkvm 3.1.0");
    }

    function testRejectsForgedProofTamperedValuesAndWrongSelector() public view {
        bytes memory seal260 = _makeGroth16Proof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL);
        bytes memory rawSeal = _slice(seal260, 4, 256);

        // Valores públicos adulterados devem falhar.
        bytes memory tamperedValues = bytes("arkhe-p2p-tampered-risc0-journal-v1");
        require(!verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, tamperedValues, seal260), "tampered public values must fail");

        // programVKey divergente ou zerado deve falhar.
        require(!verifier.verifyProof(sha256("wrong-image-id"), GOLDEN_JOURNAL, seal260), "wrong image_id must fail");
        require(!verifier.verifyProof(bytes32(0), GOLDEN_JOURNAL, seal260), "zero image_id must fail");

        // Selo de 260 bytes com seletor legado SP1 (`0xa4594c59`) ou seletor inválido deve falhar.
        bytes memory legacySp1Prefixed = abi.encodePacked(bytes4(0xa4594c59), rawSeal);
        require(legacySp1Prefixed.length == 260, "prefixed seal must be 260 bytes");
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, legacySp1Prefixed),
            "legacy SP1 selector must fail"
        );

        bytes memory badSelectorProof = abi.encodePacked(bytes4(0xdeadbeef), rawSeal);
        require(badSelectorProof.length == 260, "bad selector proof must be 260 bytes");
        require(
            !verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, badSelectorProof), "invalid selector must fail"
        );

        // Prova gerada para VK de teste não pode verificar na VK de produção RISC Zero 3.1.0.
        require(
            !risc0Verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, seal260),
            "test VK proof must not verify against production RISC0 verifying key"
        );

        // Prova truncada.
        bytes memory shortProof = new bytes(128);
        require(!verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, shortProof), "short proof must fail");

        // Prova zerada (256 e 260 bytes).
        bytes memory zeroProof256 = new bytes(256);
        require(!verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, zeroProof256), "zero 256 proof must fail");
        bytes memory zeroSeal260 = abi.encodePacked(verifier.RISC0_SELECTOR(), zeroProof256);
        require(!verifier.verifyProof(GOLDEN_P2P_IMAGE_ID, GOLDEN_JOURNAL, zeroSeal260), "zero 260 seal must fail");
    }

    function testVersionedVKeyRotationRestrictedToGovernance() public {
        bytes32 programId = keccak256("ARKHE_BFT_GOVERNANCE");
        bytes32 v1 = GOLDEN_P2P_IMAGE_ID;
        bytes32 v2 = sha256("arkhe-p2p-guest-v2");

        vm.prank(attacker);
        vm.expectRevert(ArkheZkVerifier.UnauthorizedGovernance.selector);
        risc0Verifier.rotateProgramVKey(programId, v1);

        vm.prank(gov);
        risc0Verifier.rotateProgramVKey(programId, v1);
        require(risc0Verifier.activeVKeys(programId) == v1, "v1 active");
        require(risc0Verifier.vkeyVersions(programId) == 1, "version 1");
        require(risc0Verifier.versionedVKeys(programId, 1) == v1, "v1 stored");

        vm.prank(gov);
        risc0Verifier.rotateProgramVKey(programId, v2);
        require(risc0Verifier.activeVKeys(programId) == v2, "v2 active");
        require(risc0Verifier.vkeyVersions(programId) == 2, "version 2");
        require(risc0Verifier.versionedVKeys(programId, 2) == v2, "v2 stored");
    }

    function _slice(bytes memory data, uint256 start, uint256 len) internal pure returns (bytes memory out) {
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = data[start + i];
        }
    }
}
