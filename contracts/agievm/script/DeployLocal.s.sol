// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {SeamS7AuthorityVerifier} from "../src/SeamS7AuthorityVerifier.sol";
import {WormGraphCheckpointAnchor} from "../src/WormGraphCheckpointAnchor.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

/// @title DeployLocal
/// @notice Script Foundry determinístico para deploy local do AGIEVM com `SafetyPlane`, `SeamS6AxiomaticCore` e `SeamS7AuthorityVerifier` reais no Anvil.
contract DeployLocal is Script {
    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    // Contas #1 e #2 do Anvil compondo o Warden Triumvirate local com a conta #0.
    address internal constant ANVIL_WARDEN_2 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address internal constant ANVIL_WARDEN_3 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

    bytes32 public constant DEFAULT_GATE_VERSION = keccak256("agievm-stage0-v0.1.0");
    bytes32 public constant DEFAULT_POLICY_ID = keccak256("policy-stage0-default");
    bytes32 public constant DEFAULT_POLICY_SCOPE = keccak256("scope:agievm:local-default");
    bytes32 public constant DEFAULT_POLICY_METADATA_HASH = keccak256("aegis-policy-local-default-v1");
    uint64 public constant DEFAULT_POLICY_TTL = 365 days;
    bytes32 public constant DEFAULT_MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 public constant CANONICAL_CONSTITUTIONAL_ROOT =
        0xc5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e;

    function run()
        external
        returns (
            SafetyPlane safetyPlane,
            ECDSAVerifier verifier,
            ModelRegistry registry,
            MockChatModel mockModel,
            ActionGate gate,
            WormGraphReceiptAnchor receiptAnchor,
            WormGraphCheckpointAnchor checkpointAnchor
        )
    {
        address deployer = vm.addr(ANVIL_DEFAULT_PK);
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 policyExpiresAt = uint64(block.timestamp) + DEFAULT_POLICY_TTL;
        uint256 policyVersion = policyRegistry.registerPolicy(
            DEFAULT_POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            DEFAULT_POLICY_SCOPE,
            policyExpiresAt,
            DEFAULT_POLICY_METADATA_HASH
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        verifier = new ECDSAVerifier();
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.configureWardenTriumvirate(deployer, ANVIL_WARDEN_2, ANVIL_WARDEN_3);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: DEFAULT_POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: DEFAULT_POLICY_METADATA_HASH,
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(DEFAULT_MODEL_ID, true);

        registry = new ModelRegistry();
        mockModel = new MockChatModel(
            "mock-chatevm-stage0", bytes("agievm-stage0-mock-reply"), keccak256("agievm-stage0-seed-salt")
        );
        registry.setModel(DEFAULT_MODEL_ID, address(mockModel));
        gate = new ActionGate(safetyPlane, verifier, registry, DEFAULT_GATE_VERSION, DEFAULT_POLICY_ID);
        safetyPlane.setAuthorizedGate(address(gate));

        SeamS6AxiomaticCore seamS6 = new SeamS6AxiomaticCore(CANONICAL_CONSTITUTIONAL_ROOT, deployer);
        gate.setSeamS6(seamS6);
        gate.setSeamS6Required(true);
        gate.setExpectedConstitutionalRoot(seamS6.constitutionalRoot());

        SeamS7AuthorityVerifier seamS7 = new SeamS7AuthorityVerifier(deployer);
        gate.setSeamS7(seamS7);

        receiptAnchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(receiptAnchor);
        checkpointAnchor = new WormGraphCheckpointAnchor(deployer);

        vm.stopBroadcast();
    }
}
