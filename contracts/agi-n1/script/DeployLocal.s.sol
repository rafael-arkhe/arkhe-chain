// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {AgiN1ActionGate} from "../AgiN1ActionGate.sol";
import {ModelVersionRegistry} from "../ModelVersionRegistry.sol";
import {AgiN1SafetyPlane} from "../AgiN1SafetyPlane.sol";

/// @title DeployLocal
/// @notice Script Foundry determinístico para deploy dos contratos AGI-N1 Stage 0 no Anvil local.
contract DeployLocal is Script {
    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    // Conta #1 do Anvil usada como guardião do SafetyPlane em ambiente local.
    address internal constant ANVIL_SAFETY_SIGNER = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;

    string public constant DEFAULT_MODEL_NAME = "arkhe-agi-n1";
    string public constant DEFAULT_MODEL_VERSION = "1.0.0";
    address public constant DEFAULT_MODEL_IMPL = address(0x1001);

    bytes32 public constant DEFAULT_POLICY_ID = keccak256("agi-n1-policy-stage0");
    string public constant DEFAULT_POLICY_VERSION = "0.1.0";

    uint16 public constant SAFETY_MAX_RISK = 8000;
    uint16 public constant POLICY_MAX_RISK = 5000;
    uint16 public constant MIN_EVIDENCE_COVERAGE = 8000;
    uint256 public constant MIN_EVIDENCE_REFS = 1;

    bytes32 public constant ACTION_READ = keccak256("READ_QUERY");
    bytes32 public constant ACTION_WRITE_ALLOWED = keccak256("WRITE_LEDGER");
    bytes32 public constant ACTION_WRITE_DENIED = keccak256("WRITE_ADMIN_OVERRIDE");

    function run()
        external
        returns (
            ECDSAVerifier verifier,
            ModelRegistry agievmRegistry,
            ModelVersionRegistry versionRegistry,
            AgiN1SafetyPlane safetyPlane,
            AgiN1ActionGate gate
        )
    {
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        verifier = new ECDSAVerifier();
        agievmRegistry = new ModelRegistry();
        versionRegistry = new ModelVersionRegistry(agievmRegistry);
        agievmRegistry.setGateAdapter(address(versionRegistry));
        versionRegistry.setMetacognitiveGate(vm.addr(ANVIL_DEFAULT_PK));
        versionRegistry.registerModel(DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION, DEFAULT_MODEL_IMPL);
        versionRegistry.promote(DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION);

        safetyPlane = new AgiN1SafetyPlane(verifier, ANVIL_SAFETY_SIGNER, SAFETY_MAX_RISK);
        safetyPlane.setActionTypeAllowed(ACTION_READ, true);
        safetyPlane.setActionTypeAllowed(ACTION_WRITE_ALLOWED, true);
        safetyPlane.setActionTypeAllowed(ACTION_WRITE_DENIED, true);

        gate = new AgiN1ActionGate(
            verifier,
            versionRegistry,
            safetyPlane,
            DEFAULT_POLICY_ID,
            DEFAULT_POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gate.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);

        vm.stopBroadcast();
    }
}
