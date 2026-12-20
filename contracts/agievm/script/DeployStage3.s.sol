// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {AutomataDcapQuoteAdapter} from "../src/AutomataDcapQuoteAdapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {EIP1271Verifier} from "../src/EIP1271Verifier.sol";
import {HtnStepVerifier} from "../src/HtnStepVerifier.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {P256Verifier} from "../src/P256Verifier.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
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
/// @notice Script Foundry para deploy completo do AGIEVM Stage 3 com `SignatureVerifierRouter`,
///         `WormGraphReceiptAnchor`, `HtnStepVerifier`, `SafetyPlane` unificado e modelo explícito.
contract DeployStage3 {
    error MissingChatModel();
    error MissingEd25519Verifier();

    struct Deployment {
        AegisPolicyRegistry policyRegistry;
        SafetyPlane safetyPlane;
        SignatureVerifierRouter verifierRouter;
        ModelRegistry registry;
        ActionGate gate;
        WormGraphReceiptAnchor receiptAnchor;
        HtnStepVerifier htnStepVerifier;
    }

    VmDeployStage3 private constant vm = VmDeployStage3(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    address internal constant ANVIL_WARDEN_2 = 0x70997970C51812dc3A010C7d01b50e0d17dc79C8;
    address internal constant ANVIL_WARDEN_3 = 0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC;

    bytes32 public constant DEFAULT_GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 public constant DEFAULT_POLICY_ID = keccak256("policy-aegis-stage3-default");
    bytes32 public constant DEFAULT_POLICY_SCOPE = keccak256("scope:agievm:stage3-default");
    bytes32 public constant DEFAULT_POLICY_HASH = keccak256("aegis-policy-v1");
    bytes32 public constant DEFAULT_MODEL_ID = keccak256("chatevm-stage3-v1");
    uint256 public constant DEFAULT_MAX_GAS = 500_000;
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

    /// @notice Implanta a pilha AGIEVM Stage 3 completa exigindo modelo explícito e verificador Ed25519.
    /// @dev Não faz fallback silencioso para `MockChatModel` em nenhum ambiente.
    function run(address chatModel, address ed25519Verifier, address stylusP256Verifier, bool enableRip7212)
        external
        returns (Deployment memory deployed)
    {
        if (chatModel == address(0) || chatModel.code.length == 0) {
            revert MissingChatModel();
        }
        if (ed25519Verifier == address(0)) {
            revert MissingEd25519Verifier();
        }

        address guardian = vm.addr(ANVIL_DEFAULT_PK);
        vm.startBroadcast(ANVIL_DEFAULT_PK);

        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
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

        ECDSAVerifier ecdsaVerifier = new ECDSAVerifier();
        EIP1271Verifier eip1271Verifier = new EIP1271Verifier(0);
        P256Verifier p256Verifier = new P256Verifier();
        SignatureVerifierRouter router = new SignatureVerifierRouter(
            ecdsaVerifier, eip1271Verifier, p256Verifier, ISignatureVerifier(ed25519Verifier)
        );

        SafetyPlane safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(router);
        safetyPlane.configureWardenTriumvirate(guardian, ANVIL_WARDEN_2, ANVIL_WARDEN_3);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: DEFAULT_POLICY_ID,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: DEFAULT_POLICY_HASH,
                activatedAt: 0
            })
        );
        safetyPlane.setWindowConfig(60, 1_000);
        safetyPlane.setModelWindowBudget(DEFAULT_MODEL_ID, 500);
        safetyPlane.setDefaultMaxGas(DEFAULT_MAX_GAS);

        ModelRegistry registry = new ModelRegistry();
        registry.setModel(DEFAULT_MODEL_ID, chatModel);
        safetyPlane.setModelAllowed(DEFAULT_MODEL_ID, true);

        ActionGate gate = new ActionGate(safetyPlane, router, registry, DEFAULT_GATE_VERSION, DEFAULT_POLICY_ID);
        gate.setPolicyRegistry(policyRegistry);
        gate.setDefaultActionScope(DEFAULT_POLICY_SCOPE);
        gate.setVerifier(ReasonCodes.SCHEME_EIP1271, address(router));
        gate.setVerifier(ReasonCodes.SCHEME_P256_SECP256R1, address(router));
        gate.setVerifier(ReasonCodes.SCHEME_ED25519, address(router));

        WormGraphReceiptAnchor receiptAnchor = new WormGraphReceiptAnchor(address(gate));
        gate.setReceiptAnchor(receiptAnchor);

        HtnStepVerifier htnStepVerifier = new HtnStepVerifier(address(gate), receiptAnchor);
        gate.setHtnStepVerifier(htnStepVerifier);

        safetyPlane.setAuthorizedGate(address(gate));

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

        deployed = Deployment({
            policyRegistry: policyRegistry,
            safetyPlane: safetyPlane,
            verifierRouter: router,
            registry: registry,
            gate: gate,
            receiptAnchor: receiptAnchor,
            htnStepVerifier: htnStepVerifier
        });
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
