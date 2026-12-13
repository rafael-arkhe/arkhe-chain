// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {SafetyPlaneStub} from "../src/SafetyPlaneStub.sol";
import {WormGraphCheckpointAnchor} from "../src/WormGraphCheckpointAnchor.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

/// @title DeployLocal
/// @notice Script Foundry determinístico para deploy do AGIEVM Stage 0 no Anvil local.
contract DeployLocal is Script {

    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK =
        0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    bytes32 public constant DEFAULT_GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 public constant DEFAULT_POLICY_ID = keccak256("policy-stage0-default");
    bytes32 public constant DEFAULT_MODEL_ID = keccak256("chatevm-mock-v0");

    function run()
        external
        returns (
            SafetyPlaneStub safetyPlane,
            ECDSAVerifier verifier,
            ModelRegistry registry,
            MockChatModel mockModel,
            ActionGate gate,
            WormGraphReceiptAnchor receiptAnchor,
            WormGraphCheckpointAnchor checkpointAnchor
        )
    {
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel(
            "mock-chatevm-stage0",
            bytes("agievm-stage0-mock-reply"),
            keccak256("agievm-stage0-seed-salt")
        );
        registry.setModel(DEFAULT_MODEL_ID, address(mockModel));
        gate = new ActionGate(
            safetyPlane,
            verifier,
            registry,
            DEFAULT_GATE_VERSION,
            DEFAULT_POLICY_ID
        );
        receiptAnchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(receiptAnchor);
        checkpointAnchor = new WormGraphCheckpointAnchor(vm.addr(ANVIL_DEFAULT_PK));

        vm.stopBroadcast();
    }
}
