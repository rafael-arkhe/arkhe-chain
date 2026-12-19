// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {AutomataDcapQuoteAdapter} from "../src/AutomataDcapQuoteAdapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {EIP1271Verifier} from "../src/EIP1271Verifier.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {P256Verifier} from "../src/P256Verifier.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {SeamS7AuthorityVerifier} from "../src/SeamS7AuthorityVerifier.sol";
import {SignatureVerifierRouter} from "../src/SignatureVerifierRouter.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

interface VmDeployStage3 {
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
    function addr(uint256 privateKey) external returns (address);
}

/// @title DeployStage3
/// @notice Script Foundry para deploy do AGIEVM Stage 3 com `SafetyPlane`, `SignatureVerifierRouter`,
///         `WormGraphReceiptAnchor` e `ActionGate`.
contract DeployStage3 {
    VmDeployStage3 private constant vm = VmDeployStage3(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    address internal constant ANVIL_WARDEN_2 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address internal constant ANVIL_WARDEN_3 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

    bytes32 public constant DEFAULT_GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 public constant DEFAULT_POLICY_ID = keccak256("policy-aegis-stage3-default");
    bytes32 public constant DEFAULT_POLICY_SCOPE = keccak256("scope:agievm:stage3-default");
    bytes32 public constant DEFAULT_POLICY_HASH = keccak256("aegis-policy-v1");
    bytes32 public constant DEFAULT_MODEL_ID = keccak256("chatevm-mock-v0");
    uint256 public constant DEFAULT_CHAT_MAX_GAS = 500_000;
    bytes32 public constant CANONICAL_CONSTITUTIONAL_ROOT =
        0xc5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e;
    uint256 public constant DEFAULT_AUTOMATA_GAS_CAP = 5_000_000;
    uint256 public constant NO_RIP7212_ONCHAIN_GAS_THRESHOLD = 4_000_000;

    error MissingAutomataAttestationAddress();
    error MissingZkDcapFallbackAddress();

    struct AutomataDcapDeployConfig {
        address governance;
        address automataAttestation;
        address zkDcapAttestation;
        address pccsRouter;
        uint256 verifyGasCap;
        bool rip7212Available;
        address wavsTeeVerifier;
    }

    /// @notice Executa o deploy completo do Stage 3 com parâmetros padrão de `IChatModel` e Ed25519.
    function run(address stylusP256Verifier, bool enableRip7212)
        external
        returns (
            SafetyPlane safetyPlane,
            SignatureVerifierRouter router,
            ModelRegistry registry,
            address chatModel,
            ActionGate gate,
            WormGraphReceiptAnchor receiptAnchor
        )
    {
        return _deploy(stylusP256Verifier, enableRip7212, address(0), address(0));
    }

    /// @notice Executa o deploy completo do Stage 3 permitindo parametrizar `IChatModel` e verificador Ed25519.
    function runWithConfig(
        address stylusP256Verifier,
        bool enableRip7212,
        address chatModelAddress,
        address ed25519VerifierAddress
    )
        external
        returns (
            SafetyPlane safetyPlane,
            SignatureVerifierRouter router,
            ModelRegistry registry,
            address chatModel,
            ActionGate gate,
            WormGraphReceiptAnchor receiptAnchor
        )
    {
        return _deploy(stylusP256Verifier, enableRip7212, chatModelAddress, ed25519VerifierAddress);
    }

    function _deploy(
        address stylusP256Verifier,
        bool enableRip7212,
        address chatModelAddress,
        address ed25519VerifierAddress
    )
        internal
        returns (
            SafetyPlane safetyPlane,
            SignatureVerifierRouter router,
            ModelRegistry registry,
            address chatModel,
            ActionGate gate,
            WormGraphReceiptAnchor receiptAnchor
        )
    {
        address guardian = vm.addr(ANVIL_DEFAULT_PK);
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 expiresAt = uint64(block.timestamp) + 365 days;
        uint256 policyVersion = policyRegistry.registerPolicy(
            DEFAULT_POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            DEFAULT_POLICY_SCOPE,
            expiresAt,
            DEFAULT_POLICY_HASH
        );

        safetyPlane = new SafetyPlane(policyRegistry);
        ECDSAVerifier ecdsaVerifier = new ECDSAVerifier();
        EIP1271Verifier eip1271Verifier = new EIP1271Verifier(0);
        P256Verifier p256Verifier = new P256Verifier();
        ISignatureVerifier ed25519Verifier = ed25519VerifierAddress != address(0)
            ? ISignatureVerifier(ed25519VerifierAddress)
            : ISignatureVerifier(address(ecdsaVerifier));
        router = new SignatureVerifierRouter(ecdsaVerifier, eip1271Verifier, p256Verifier, ed25519Verifier);

        safetyPlane.setSignatureVerifier(router);
        safetyPlane.configureWardenTriumvirate(guardian, ANVIL_WARDEN_2, ANVIL_WARDEN_3);
        safetyPlane.setActivePolicy(DEFAULT_POLICY_ID, policyVersion);
        safetyPlane.setWindowConfig(60, 1_000);
        safetyPlane.setModelWindowBudget(DEFAULT_MODEL_ID, 500);
        safetyPlane.setDefaultMaxGas(DEFAULT_CHAT_MAX_GAS);

        registry = new ModelRegistry();
        if (chatModelAddress != address(0)) {
            chatModel = chatModelAddress;
        } else {
            MockChatModel mockModel = new MockChatModel(
                "mock-chatevm-stage3", bytes("agievm-stage3-mock-reply"), keccak256("agievm-stage3-seed-salt")
            );
            chatModel = address(mockModel);
        }
        registry.setModel(DEFAULT_MODEL_ID, chatModel);
        safetyPlane.setModelAllowed(DEFAULT_MODEL_ID, true);

        gate = new ActionGate(safetyPlane, router, registry, DEFAULT_GATE_VERSION, DEFAULT_POLICY_ID);
        gate.setPolicyRegistry(policyRegistry);
        safetyPlane.setAuthorizedGate(address(gate));

        receiptAnchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(receiptAnchor);

        SeamS6AxiomaticCore seamS6 = new SeamS6AxiomaticCore(CANONICAL_CONSTITUTIONAL_ROOT, guardian);
        gate.setSeamS6(seamS6);
        gate.setSeamS6Required(true);
        gate.setExpectedConstitutionalRoot(seamS6.constitutionalRoot());

        SeamS7AuthorityVerifier seamS7 = new SeamS7AuthorityVerifier(guardian);
        gate.setSeamS7(seamS7);

        if (stylusP256Verifier != address(0)) {
            gate.setP256StylusVerifier(stylusP256Verifier);
        }
        if (enableRip7212) {
            gate.setRip7212Enabled(true);
        }

        vm.stopBroadcast();
    }

    /// @notice Implanta `AutomataDcapQuoteAdapter` para uma rede AGIEVM customizada, vinculando o endereço
    ///         configurado de `AutomataDcapAttestationFee` e do Automata PCCS Router. Quando `rip7212Available`
    ///         é falso e o teto de gas configurado excede `NO_RIP7212_ONCHAIN_GAS_THRESHOLD`, ativa o fallback
    ///         para o verificador ZK-DCAP (`zkDcapAttestation`), falhando fechado se ausente.
    function deployAutomataDcapAdapter(AutomataDcapDeployConfig calldata cfg)
        external
        returns (AutomataDcapQuoteAdapter adapter, bool usedZkDcapFallback)
    {
        uint256 gasCap = cfg.verifyGasCap == 0 ? DEFAULT_AUTOMATA_GAS_CAP : cfg.verifyGasCap;
        address targetAttestation = cfg.automataAttestation;

        if (!cfg.rip7212Available && gasCap > NO_RIP7212_ONCHAIN_GAS_THRESHOLD) {
            if (cfg.zkDcapAttestation == address(0)) {
                revert MissingZkDcapFallbackAddress();
            }
            targetAttestation = cfg.zkDcapAttestation;
            usedZkDcapFallback = true;
        } else if (targetAttestation == address(0)) {
            revert MissingAutomataAttestationAddress();
        }

        address gov = cfg.governance == address(0) ? vm.addr(ANVIL_DEFAULT_PK) : cfg.governance;

        vm.startBroadcast(ANVIL_DEFAULT_PK);
        adapter = new AutomataDcapQuoteAdapter(gov, targetAttestation, cfg.pccsRouter, gasCap, usedZkDcapFallback);
        if (cfg.wavsTeeVerifier != address(0)) {
            WavsSgxTeeVerifier(cfg.wavsTeeVerifier).setDcapQuoteVerifier(address(adapter), true);
        }
        vm.stopBroadcast();
    }
}
