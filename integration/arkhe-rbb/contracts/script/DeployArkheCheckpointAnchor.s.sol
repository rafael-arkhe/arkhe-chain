// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.30;

import {ArkheCheckpointAnchor} from "../ArkheCheckpointAnchor.sol";

interface Vm {
    function envAddress(string calldata name) external view returns (address);
    function envBytes32(string calldata name) external view returns (bytes32);
    function startBroadcast() external;
    function stopBroadcast() external;
}

/// @notice Script determinístico de deploy para o contrato canônico `ArkheCheckpointAnchor`.
contract DeployArkheCheckpointAnchor {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    function run() external returns (ArkheCheckpointAnchor deployed) {
        address registry = VM.envAddress("ARKHE_REGISTRY_ADDRESS");
        bytes32 genesisHash = VM.envBytes32("ARKHE_ANCHOR_GENESIS_HASH");

        VM.startBroadcast();
        deployed = new ArkheCheckpointAnchor(registry, genesisHash);
        VM.stopBroadcast();
    }
}
