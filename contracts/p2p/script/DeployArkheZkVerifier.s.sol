// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {Sp1Groth16VerifyingKey} from "../Sp1Groth16VerifyingKey.sol";

interface VmDeploy {
    function envAddress(string calldata name) external view returns (address);
    function envOr(string calldata name, bytes32 defaultValue) external view returns (bytes32);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/**
 * @title DeployArkheZkVerifier
 * @notice Script Foundry de implantação de `ArkheZkVerifier.sol` com as constantes
 *         de produção BN254 Groth16 do SP1 v5.0.0 (`Sp1Groth16VerifyingKey.sp1V5VerifyingKey()`).
 */
contract DeployArkheZkVerifier {
    VmDeploy internal constant vm =
        VmDeploy(address(uint160(uint256(keccak256("hevm cheat code")))));

    /// @notice `programVKey` determinístico do ELF `arkhe-zkvm-guest` compilado com SP1 v5.2.4.
    bytes32 public constant DEFAULT_ARKHE_GUEST_VKEY =
        0x00c83eb086de1f642f5e80d86ec4b0e6e5a5cd314be6241f6ab6d124318bdc8a;

    bytes32 public constant PROGRAM_SETTLEMENT = keccak256("ARKHE_SETTLEMENT");
    bytes32 public constant PROGRAM_BFT_GOVERNANCE = keccak256("ARKHE_BFT_GOVERNANCE");
    bytes32 public constant PROGRAM_INFERENCE = keccak256("ARKHE_INFERENCE");

    function run() external returns (ArkheZkVerifier verifier) {
        address governance = vm.envAddress("ARKHE_ZK_GOVERNANCE");
        bytes32 guestVKey = vm.envOr("ARKHE_ZKVM_PROGRAM_VKEY", DEFAULT_ARKHE_GUEST_VKEY);

        vm.startBroadcast();
        verifier = new ArkheZkVerifier(governance, Sp1Groth16VerifyingKey.sp1V5VerifyingKey());
        if (governance == msg.sender) {
            verifier.rotateProgramVKey(PROGRAM_SETTLEMENT, guestVKey);
            verifier.rotateProgramVKey(PROGRAM_BFT_GOVERNANCE, guestVKey);
            verifier.rotateProgramVKey(PROGRAM_INFERENCE, guestVKey);
        }
        vm.stopBroadcast();
    }
}
