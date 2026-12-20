// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";

/// @title DeployLocal
/// @notice Script Foundry determinístico para deploy da pilha canônica AGIEVM/AGI-N1 no Anvil local.
contract DeployLocal is Script {
    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    // Conta #1 do Anvil usada como Warden 1 do SafetyPlane em ambiente local (com contas #2 e #3 no triunvirato).
    address internal constant ANVIL_SAFETY_SIGNER = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address internal constant ANVIL_WARDEN_2 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;
    address internal constant ANVIL_WARDEN_3 = 0x90F79bf6EB2c4f870365E785982E1f101E93b906;

    string public constant DEFAULT_MODEL_NAME = "arkhe-agi-n1";
    string public constant DEFAULT_MODEL_VERSION = "1.0.0";
    address public constant DEFAULT_MODEL_IMPL = address(0x1001);

    bytes32 public constant DEFAULT_POLICY_ID = keccak256("agi-n1-policy-stage0");
    string public constant DEFAULT_POLICY_VERSION = "0.1.0";

    uint16 public constant POLICY_MAX_RISK = 5000;
    uint16 public constant MIN_EVIDENCE_COVERAGE = 8000;
    uint256 public constant MIN_EVIDENCE_REFS = 1;

    bytes32 public constant ACTION_READ = keccak256("READ_QUERY");
    bytes32 public constant ACTION_WRITE_ALLOWED = keccak256("WRITE_LEDGER");
    bytes32 public constant ACTION_WRITE_DENIED = keccak256("WRITE_ADMIN_OVERRIDE");
    bytes32 public constant DEFAULT_CONSENT_SCOPE = keccak256("consent-lgpd-v1");
    bytes32 public constant DEFAULT_PREREG_HASH = keccak256("agi-n1-stage0-local-prereg-v1");

    function run()
        external
        returns (
            ECDSAVerifier verifier,
            AegisPolicyRegistry policyRegistry,
            ModelRegistry modelRegistry,
            SafetyPlane safetyPlane,
            AgiN1GateFacade gate
        )
    {
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        verifier = new ECDSAVerifier();
        policyRegistry = new AegisPolicyRegistry();
        modelRegistry = new ModelRegistry();

        bytes32 modelId = modelRegistry.registerModelVersion(
            DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION, DEFAULT_MODEL_IMPL, DEFAULT_PREREG_HASH
        );
        modelRegistry.pinModelVersion(DEFAULT_MODEL_NAME, DEFAULT_MODEL_VERSION);

        uint256 policyVersionNum = policyRegistry.registerPolicy(
            DEFAULT_POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_READ,
            uint64(block.timestamp + 365 days),
            keccak256("agi-n1-stage0-local-policy")
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.configureWardenTriumvirate(ANVIL_SAFETY_SIGNER, ANVIL_WARDEN_2, ANVIL_WARDEN_3);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: DEFAULT_POLICY_ID,
                policyVersion: policyVersionNum,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-stage0-local-policy"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);
        safetyPlane.registerConsentScope(DEFAULT_CONSENT_SCOPE, true, uint64(block.timestamp + 365 days), bytes32(0));

        gate = new AgiN1GateFacade(
            verifier,
            modelRegistry,
            safetyPlane,
            DEFAULT_POLICY_ID,
            DEFAULT_POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        safetyPlane.setAuthorizedGate(address(gate));
        gate.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
        gate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(vm.addr(ANVIL_DEFAULT_PK)), true);

        vm.stopBroadcast();
    }
}
