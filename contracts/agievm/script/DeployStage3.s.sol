// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {AegisSafetyPlane} from "../src/AegisSafetyPlane.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";

interface VmDeployStage3 {
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
    function addr(uint256 privateKey) external returns (address);
}

/// @title DeployStage3
/// @notice Script Foundry para deploy do AGIEVM Stage 3 com AegisSafetyPlane e ActionGate estendido.
contract DeployStage3 {
    VmDeployStage3 private constant vm =
        VmDeployStage3(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK =
        0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    bytes32 public constant DEFAULT_GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 public constant DEFAULT_POLICY_ID = keccak256("policy-aegis-stage3-default");
    bytes32 public constant DEFAULT_POLICY_HASH = keccak256("aegis-policy-v1");
    bytes32 public constant DEFAULT_MODEL_ID = keccak256("chatevm-mock-v0");

    function run(address stylusP256Verifier, bool enableRip7212)
        external
        returns (
            AegisSafetyPlane safetyPlane,
            ECDSAVerifier verifier,
            ModelRegistry registry,
            MockChatModel mockModel,
            ActionGate gate
        )
    {
        address guardian = vm.addr(ANVIL_DEFAULT_PK);
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        safetyPlane = new AegisSafetyPlane(
            guardian,
            DEFAULT_POLICY_HASH,
            60,
            1_000,
            500,
            2,
            true,
            false
        );
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel(
            "mock-chatevm-stage3",
            bytes("agievm-stage3-mock-reply"),
            keccak256("agievm-stage3-seed-salt")
        );
        registry.setModel(DEFAULT_MODEL_ID, address(mockModel));
        safetyPlane.setModelAllowed(DEFAULT_MODEL_ID, true);

        gate = new ActionGate(
            safetyPlane,
            verifier,
            registry,
            DEFAULT_GATE_VERSION,
            DEFAULT_POLICY_ID
        );
        safetyPlane.setAuthorizedGate(address(gate));

        if (stylusP256Verifier != address(0)) {
            gate.setP256StylusVerifier(stylusP256Verifier);
        }
        if (enableRip7212) {
            gate.setRip7212Enabled(true);
        }

        vm.stopBroadcast();
    }
}
