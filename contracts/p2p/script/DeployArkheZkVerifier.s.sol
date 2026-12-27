// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier, Risc0Groth16VerifyingKey} from "../ArkheZkVerifier.sol";

interface VmDeploy {
    function envAddress(string calldata name) external view returns (address);
    function envOr(string calldata name, bytes32 defaultValue) external view returns (bytes32);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/**
 * @title DeployArkheZkVerifier
 * @notice Script Foundry de implantação de `ArkheZkVerifier.sol` com as constantes
 *         canônicas BN254 Groth16 do RISC Zero 3.1.0 (`risc0-groth16 3.0.6`).
 */
contract DeployArkheZkVerifier {
    VmDeploy internal constant vm = VmDeploy(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice `image_id` determinístico do ELF `arkhe-zkvm-guest` compilado com RISC Zero 3.1.0
    ///         (pareado com `PINNED_GUEST_IMAGE_ID` em `arkhe-zkvm-prover`).
    bytes32 public constant DEFAULT_ARKHE_GUEST_VKEY =
        0x3f52c1aa0f23ce1026da5a1b4a0d1e22b964c19ad3f6b8bc760f25c3332369c6;

    bytes32 public constant PROGRAM_SETTLEMENT = keccak256("ARKHE_SETTLEMENT");
    bytes32 public constant PROGRAM_BFT_GOVERNANCE = keccak256("ARKHE_BFT_GOVERNANCE");
    bytes32 public constant PROGRAM_INFERENCE = keccak256("ARKHE_INFERENCE");

    function deploy(address governance, bytes32 guestVKey) public returns (ArkheZkVerifier verifier) {
        verifier = _deploy(governance, guestVKey);
    }

    function run() external returns (ArkheZkVerifier verifier) {
        address governance = vm.envAddress("ARKHE_ZK_GOVERNANCE");
        bytes32 guestVKey = vm.envOr("ARKHE_ZKVM_PROGRAM_VKEY", DEFAULT_ARKHE_GUEST_VKEY);

        vm.startBroadcast();
        verifier = _deploy(governance, guestVKey);
        vm.stopBroadcast();
    }

    function _deploy(address governance, bytes32 guestVKey) internal returns (ArkheZkVerifier verifier) {
        verifier = new ArkheZkVerifier(governance, Risc0Groth16VerifyingKey.verifyingKey());
        if (governance == msg.sender || governance == address(this)) {
            verifier.rotateProgramVKey(PROGRAM_SETTLEMENT, guestVKey);
            verifier.rotateProgramVKey(PROGRAM_BFT_GOVERNANCE, guestVKey);
            verifier.rotateProgramVKey(PROGRAM_INFERENCE, guestVKey);
        }
    }
}
