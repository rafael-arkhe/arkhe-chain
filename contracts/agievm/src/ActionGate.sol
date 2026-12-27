// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {AegisPolicyRegistry} from "./AegisPolicyRegistry.sol";
import {IBitLlmReceiptValidator} from "./IBitLlmReceiptValidator.sol";
import {IChatModel} from "./IChatModel.sol";
import {IDualFactorGroth16Verifier} from "./IDualFactorVerifiers.sol";
import {IERC1271} from "./IERC1271.sol";
import {IHTNCompositionalStepVerifier, IHTNStepVerifier, IHTNOodStepVerifier} from "./IHTNStepVerifier.sol";
import {IOpenACVerifier} from "./IOpenACVerifier.sol";
import {IP256StylusVerifier} from "./IP256StylusVerifier.sol";
import {IProofSchemeVerifier, ITeeAttestationVerifier} from "./IProofSchemeVerifier.sol";
import {ISafetyPlane, ISafetyPlaneV2} from "./ISafetyPlane.sol";
import {ISeamS6} from "./ISeamS6.sol";
import {ISeamS7} from "./ISeamS7.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "./WormGraphReceiptAnchor.sol";

interface IPolicyRegistryProvider {
    function policyRegistry() external view returns (AegisPolicyRegistry);
}

/// @title ActionGate
/// @notice Portão de execução on-chain do AGIEVM.
/// @dev Delega verificação criptográfica a ISignatureVerifier e impõe a ordem estrita M1:
///      ISafetyPlane.evaluateAction -> Verificador (ECDSA / EIP-1271 inline / P-256 Stylus ou RIP-7212)
///      -> nonce monotônico -> ModelRegistry.resolve(modelId) -> IChatModel.chat(bytes).
///      Invariante anti-griefing em `!chatOk` (OOG/revert de `IChatModel.chat`): todo gás efetivamente
///      medido por `_invokeChatModel` é contabilizado em `ISafetyPlaneV2.recordGasConsumption(modelId, gasUsed)`
///      antes do curto-circuito `REJECTED_GAS_LIMIT_EXCEEDED`, e `lastNonce[signerKey]` permanece consumido
///      (sem rollback), impedindo replay ilimitado da mesma assinatura.
contract ActionGate {
    error ZeroAddress();
    error Unauthorized();
    error InvalidScheme();
    error ReceiptAnchorAlreadySet();
    error InvalidTrustConfig();
    error InvalidTrustAttestation();
    error NonProductionOpenACVerifier();
    error InvalidPreregManifestDigest(bytes32 expected, bytes32 actual);
    error HorizonOodHalted(bytes32 planId, uint256 stepIndex, bytes32 reasonCode);
    error MissingAttestedEvidentiaryAnchor();

    struct AttestedEvidentiaryAnchoring {
        bytes32 receiptHash;
        bytes32 modelWeightsHash;
        bytes32 teeQuoteHash;
        bytes32 microkernelPolicyHash;
        uint64 anchoredSeq;
        bytes32 mmrRoot;
    }

    enum ActionType {
        CHAT,
        TOOL_CALL,
        STATE_TRANSITION
    }

    /// @notice Fronteira de agência entre chamadas puramente epistêmicas (`EPISTEMIC_ADVISORY`) e ações
    ///         infraestruturais executáveis (`INFRASTRUCTURAL_EXECUTABLE`, cobrindo `TOOL_CALL` e
    ///         `STATE_TRANSITION`). Toda `ActionType` classificada em `INFRASTRUCTURAL_EXECUTABLE` exige
    ///         obrigatoriamente OW-G2 (atestação TEE/prova) e OW-G3 (ancoragem probatória atestada) para
    ///         modelos open-weight em modo estritamente fail-closed.
    enum AgencyThreshold {
        EPISTEMIC_ADVISORY,
        INFRASTRUCTURAL_EXECUTABLE
    }

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
    }

    struct DualFactorProof {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256[2] publicInputs;
        bytes32 workloadId;
        bytes teeAttestation;
    }

    struct TrustAttestation {
        uint256 trustScore;
        uint64 lastVerifiedAt;
        bool attested;
        bytes32 evidenceDigest;
        uint8 tauLabel;
    }

    struct ActionRequestV2 {
        bytes32 proposalHash;
        bytes32 modelId;
        uint256 nonce;
        bytes prompt;
        bytes signature;
        bytes pubkey;
        bytes32 signatureScheme;
        uint256 capabilityFlags;
        bytes32 skillId;
        bytes32 skillHash;
        ActionType actionType;
        string dappName;
        bytes32 proofSchemeId;
        bytes32 workloadId;
        bytes proofEnvelope;
        bytes32[] proofPublicInputs;
        bytes teeAttestation;
        DualFactorProof dualFactor;
        bytes32 actionScope;
        bytes32 planId;
        uint256 stepIndex;
        bytes32 parentReceiptHash;
        uint64 policyEpoch;
        bytes32 preregManifestDigest;
    }

    struct _ExecutionDigests {
        bytes32 s6ConstitutionalRoot;
        bytes32 s6QuorumDigest;
        bytes32 proofDigest;
        bytes32 bitLlmReceiptDigest;
        bytes32 seamS7Digest;
        bytes32 chatSeed;
        uint256 chatGasUsed;
        bytes32 replyHash;
        bytes replyBytes;
        bool enforceG0;
        bool hasProofEnvelope;
        bool hasDualFactor;
    }

    event ReceiptAnchorBound(address indexed receiptAnchor);
    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event ProofSchemeRouterUpdated(address indexed previousRouter, address indexed newRouter);
    event TeeAttestationVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event DualFactorVerifiersUpdated(address indexed zkVerifier, address indexed teeVerifier);
    event HighValueActionVerified(
        bytes32 indexed receiptHash,
        bytes32 indexed modelId,
        bytes32 indexed proofSchemeId,
        bytes32 proofDigest,
        bytes32 preregManifestDigest
    );
    event ExpectedPreregManifestDigestUpdated(bytes32 indexed previousDigest, bytes32 indexed newDigest);
    event PolicyRegistryUpdated(address indexed previousRegistry, address indexed newRegistry);
    event OpenACVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event OpenACRequiredUpdated(bool required);
    event SeamS6Updated(address indexed previousSeamS6, address indexed newSeamS6);
    event SeamS6RequiredUpdated(bool required);
    event ExpectedConstitutionalRootUpdated(bytes32 indexed previousRoot, bytes32 indexed newRoot);
    event SeamS7Updated(address indexed previousVerifier, address indexed newVerifier);
    event SeamS7Verified(
        bytes32 indexed receiptHash, bytes32 indexed proposalHash, bytes32 indexed modelId, bytes32 seamDigest
    );
    event GateShortCircuited(
        bytes32 indexed terminalState, bytes32 indexed causeCode, bytes32 indexed proposalHash, bytes32 modelId
    );
    event IdentityProofVerified(
        bytes32 indexed receiptHash, bytes32 indexed nullifier, bytes32 indexed issuerId, bytes32 merkleRoot
    );

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint256 gasUsed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    event ActionReceiptV2Anchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        uint256 nonce,
        bytes32 chatSeed,
        uint256 gasUsed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme,
        uint256 capabilityFlags,
        ActionType actionType,
        string dappName,
        bytes32 skillId,
        bytes32 skillHash,
        bytes32 proofSchemeId,
        bytes32 proofDigest,
        bytes32 planId,
        uint256 stepIndex,
        bytes32 parentReceiptHash,
        bytes32 constitutionalRoot,
        bytes32 quorumDigest
    );

    event VerifierRegistered(bytes32 indexed signatureScheme, address indexed verifier);
    event P256StylusVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event Rip7212EnabledUpdated(bool enabled);
    event TrustDecayConfigUpdated(uint256 lambdaWad, uint256 minEffectiveTrust, bool enabled);
    event AgentTrustAttested(
        bytes32 indexed signerKey, uint256 trustScore, uint64 lastVerifiedAt, bytes32 evidenceDigest, uint8 tauLabel
    );
    event TrustAttestorUpdated(address indexed previousAttestor, address indexed newAttestor);
    event BitLlmReceiptValidatorUpdated(address indexed previousValidator, address indexed newValidator);
    event BitLlmReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 bitLlmReceiptDigest,
        bytes32 weightsClaim,
        uint64 accountedTokens
    );
    event AttestedEvidentiaryAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed modelId,
        bytes32 modelWeightsHash,
        bytes32 teeQuoteHash,
        bytes32 microkernelPolicyHash,
        uint64 anchoredSeq,
        bytes32 mmrRoot
    );
    event DefaultActionScopeUpdated(bytes32 indexed previousScope, bytes32 indexed newScope);
    event HtnStepVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event PlanHorizonHalted(
        bytes32 indexed planId,
        uint256 indexed stepIndex,
        bytes32 indexed reasonCode,
        bytes32 proposalHash,
        bytes32 modelId
    );

    uint256 public constant CAP_SKILL_PIN = 1 << 0;
    uint256 public constant CAP_TYPED_ACTION = 1 << 1;
    uint256 public constant CAP_PROOF_ENVELOPE = 1 << 2;
    uint256 public constant CAP_DUAL_FACTOR_BN254_TEE = 1 << 3;
    uint256 public constant CAP_HTN_STEP = 1 << 4;
    uint256 internal constant CAP_KNOWN_MASK =
        CAP_SKILL_PIN | CAP_TYPED_ACTION | CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE | CAP_HTN_STEP;

    uint256 public constant TRUST_DECAY_SCALE = 1e18;
    uint256 internal constant LN2_WAD = 693_147_180_559_945_309;
    uint256 internal constant MAX_DECAY_X = 42 * 1e18;
    bytes32 internal constant TRUST_ATTESTATION_DOMAIN = keccak256("ARKHE_ACTION_GATE_TRUST_ATTESTATION_V1");
    bytes32 internal constant PQ_STARK_PREREG_DOMAIN = keccak256("ARKHE_PQ_STARK_PREREG_V1");

    // Rótulos epistêmicos `τ` alinhados ao enum `AcalTauLabel` em `cognition/arkhe-cognition-bridge/src/acal.rs`.
    uint8 public constant TAU_CONFIRMADO = 0;
    uint8 public constant TAU_REPORTADO = 1;
    uint8 public constant TAU_DERIVADO = 2;
    uint8 public constant TAU_HIPOTESE = 3;
    uint8 public constant TAU_NAO_ENCONTRADO = 4;

    bytes4 internal constant EIP1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 internal constant EIP1271_GAS_CAP = 100_000;
    uint256 internal constant P256_STYLUS_GAS_CAP = 250_000;
    address internal constant RIP7212_PRECOMPILE = address(0x0100);
    uint256 internal constant BN254_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 internal constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;
    uint256 internal constant STARK_P = 0x0800000000000011000000000000000000000000000000000000000000000001;

    // Parâmetros canônicos da curva NIST P-256 (secp256r1) para defesa em profundidade.
    uint256 internal constant P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant P256_HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;

    address public immutable deployer;
    address public governance;
    ISafetyPlane public immutable safetyPlane;
    ISignatureVerifier public immutable signatureVerifier;
    ModelRegistry public immutable modelRegistry;
    bytes32 public immutable gateVersion;
    bytes32 public immutable policyId;
    WormGraphReceiptAnchor public receiptAnchor;
    IProofSchemeVerifier public proofSchemeRouter;
    ITeeAttestationVerifier public teeAttestationVerifier;
    AegisPolicyRegistry public policyRegistry;
    IHTNStepVerifier public htnStepVerifier;
    bytes32 public defaultActionScope;
    IOpenACVerifier public openACVerifier;
    bool public openACRequired;
    ISeamS6 public seamS6;
    bool public seamS6Required;
    bytes32 public expectedConstitutionalRoot;
    bytes32 public expectedPreregManifestDigest;
    ISeamS7 public seamS7;
    bytes32 public lastTerminalState;
    bytes32 public lastFailureCause;
    mapping(bytes32 => bytes32) public proposalTerminalState;
    mapping(bytes32 => bytes32) public proposalFailureCause;
    mapping(bytes32 => bytes32) public receiptSeamS7Digest;

    mapping(bytes32 => address) public verifiers;
    address public p256StylusVerifier;
    bool public rip7212Enabled;
    address public zkVerifier;
    address public teeVerifier;

    mapping(bytes32 => uint256) public lastNonce;

    uint256 public trustDecayLambdaWad;
    uint256 public minEffectiveTrust;
    bool public trustEnforcementEnabled;
    address public trustAttestor;
    mapping(bytes32 => TrustAttestation) public agentTrust;
    IBitLlmReceiptValidator public bitLlmReceiptValidator;
    mapping(bytes32 => AttestedEvidentiaryAnchoring) public receiptEvidentiaryAnchoring;
    mapping(bytes32 => bool) public planHalted;
    mapping(bytes32 => bytes32) public planHaltReason;
    mapping(bytes32 => uint256) public planHaltedAtStep;

    constructor(
        ISafetyPlane safetyPlane_,
        ISignatureVerifier signatureVerifier_,
        ModelRegistry modelRegistry_,
        bytes32 gateVersion_,
        bytes32 policyId_
    ) {
        if (
            address(safetyPlane_) == address(0) || address(signatureVerifier_) == address(0)
                || address(modelRegistry_) == address(0)
        ) {
            revert ZeroAddress();
        }
        deployer = msg.sender;
        governance = msg.sender;
        safetyPlane = safetyPlane_;
        signatureVerifier = signatureVerifier_;
        modelRegistry = modelRegistry_;
        gateVersion = gateVersion_;
        policyId = policyId_;

        emit GovernanceUpdated(address(0), msg.sender);
        verifiers[ReasonCodes.SCHEME_ECDSA_SECP256K1] = address(signatureVerifier_);
        emit VerifierRegistered(ReasonCodes.SCHEME_ECDSA_SECP256K1, address(signatureVerifier_));
    }

    modifier onlyDeployer() {
        _checkDeployer();
        _;
    }

    modifier onlyGovernance() {
        _checkGovernance();
        _;
    }

    function _checkDeployer() private view {
        if (msg.sender != deployer) revert Unauthorized();
    }

    function _checkGovernance() private view {
        if (msg.sender != governance) revert Unauthorized();
    }

    function _requireNonZero(address addr) private pure {
        if (addr == address(0)) revert ZeroAddress();
    }

    /// @notice Transfere o endereço de governança autorizado a vincular `AegisPolicyRegistry`.
    function setGovernance(address newGovernance) external onlyGovernance {
        _requireNonZero(newGovernance);
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Registra ou atualiza um verificador compatível com ISignatureVerifier na tabela de despacho.
    function setVerifier(bytes32 signatureScheme, address verifier) external onlyDeployer {
        if (signatureScheme == bytes32(0)) revert InvalidScheme();
        verifiers[signatureScheme] = verifier;
        emit VerifierRegistered(signatureScheme, verifier);
    }

    /// @notice Configura o endereço do contrato Arbitrum Stylus P256StylusVerifier.
    function setP256StylusVerifier(address verifier) external onlyDeployer {
        _requireNonZero(verifier);
        address previous = p256StylusVerifier;
        p256StylusVerifier = verifier;
        emit P256StylusVerifierUpdated(previous, verifier);
    }

    /// @notice Ativa ou desativa o caminho rápido RIP-7212 (pré-compilado 0x0100) para P-256.
    function setRip7212Enabled(bool enabled) external onlyDeployer {
        rip7212Enabled = enabled;
        emit Rip7212EnabledUpdated(enabled);
    }

    /// @notice Vincula o contrato `WormGraphReceiptAnchor` uma única vez; restrito ao deployer.
    function setReceiptAnchor(WormGraphReceiptAnchor receiptAnchor_) external onlyDeployer {
        _requireNonZero(address(receiptAnchor_));
        if (address(receiptAnchor) != address(0)) revert ReceiptAnchorAlreadySet();

        receiptAnchor = receiptAnchor_;
        emit ReceiptAnchorBound(address(receiptAnchor_));
    }

    /// @notice Configura os verificadores de duplo fator (Groth16 BN254 + TEE WAVS/SGX).
    function setDualFactorVerifiers(address zkVerifier_, address teeVerifier_) external onlyDeployer {
        _requireNonZero(zkVerifier_);
        _requireNonZero(teeVerifier_);
        zkVerifier = zkVerifier_;
        teeVerifier = teeVerifier_;
        emit DualFactorVerifiersUpdated(zkVerifier_, teeVerifier_);
    }

    /// @notice Configura o roteador plugável `IProofSchemeVerifier` para ações de alto valor.
    function setProofSchemeRouter(IProofSchemeVerifier router_) external onlyDeployer {
        _requireNonZero(address(router_));
        address previous = address(proofSchemeRouter);
        proofSchemeRouter = router_;
        emit ProofSchemeRouterUpdated(previous, address(router_));
    }

    /// @notice Configura o verificador de co-atestação TEE WAVS/SGX (`ITeeAttestationVerifier`).
    function setTeeAttestationVerifier(ITeeAttestationVerifier teeVerifier_) external onlyDeployer {
        _requireNonZero(address(teeVerifier_));
        address previous = address(teeAttestationVerifier);
        teeAttestationVerifier = teeVerifier_;
        emit TeeAttestationVerifierUpdated(previous, address(teeVerifier_));
    }

    /// @notice Configura explicitamente o contrato `AegisPolicyRegistry` para verificação fail-closed de skills; restrito à governança.
    function setPolicyRegistry(AegisPolicyRegistry policyRegistry_) external onlyGovernance {
        _requireNonZero(address(policyRegistry_));
        address previous = address(policyRegistry);
        policyRegistry = policyRegistry_;
        emit PolicyRegistryUpdated(previous, address(policyRegistry_));
    }

    /// @notice Configura o escopo padrão (`defaultActionScope`) aplicado quando `ActionRequestV2.actionScope == bytes32(0)`.
    function setDefaultActionScope(bytes32 scope) external onlyDeployer {
        bytes32 previous = defaultActionScope;
        defaultActionScope = scope;
        emit DefaultActionScopeUpdated(previous, scope);
    }

    /// @notice Configura a extensão on-chain `IHTNStepVerifier` para validação de passos HTN (`CAP_HTN_STEP`).
    function setHtnStepVerifier(IHTNStepVerifier verifier_) external onlyDeployer {
        _requireNonZero(address(verifier_));
        address previous = address(htnStepVerifier);
        htnStepVerifier = verifier_;
        emit HtnStepVerifierUpdated(previous, address(verifier_));
    }

    /// @notice Configura o verificador OpenAC+ G0 (`IOpenACVerifier`); restrito à governança.
    /// @dev Bloqueia em modo fail-closed qualquer contrato simulador Fase 0 ou sem `isProductionVerifier() == true`.
    function setOpenACVerifier(IOpenACVerifier verifier_) external onlyGovernance {
        _requireNonZero(address(verifier_));
        if (address(verifier_).code.length == 0) revert NonProductionOpenACVerifier();
        try verifier_.isProductionVerifier() returns (bool isProd) {
            if (!isProd) revert NonProductionOpenACVerifier();
        } catch {
            revert NonProductionOpenACVerifier();
        }
        address previous = address(openACVerifier);
        openACVerifier = verifier_;
        emit OpenACVerifierUpdated(previous, address(verifier_));
    }

    /// @notice Ativa ou desativa a obrigatoriedade do portão de identidade G0 em todos os entrypoints; restrito à governança.
    function setOpenACRequired(bool required_) external onlyGovernance {
        openACRequired = required_;
        emit OpenACRequiredUpdated(required_);
    }

    /// @notice Configura o núcleo constitucional L7 (`ISeamS6`) executado após G0 e antes de M1; restrito à governança.
    function setSeamS6(ISeamS6 seamS6_) external onlyGovernance {
        _requireNonZero(address(seamS6_));
        address previous = address(seamS6);
        seamS6 = seamS6_;
        emit SeamS6Updated(previous, address(seamS6_));
    }

    /// @notice Ativa ou desativa a obrigatoriedade fail-closed do Seam S6 em todos os entrypoints; restrito à governança.
    function setSeamS6Required(bool required_) external onlyGovernance {
        seamS6Required = required_;
        emit SeamS6RequiredUpdated(required_);
    }

    /// @notice Configura a raiz constitucional esperada (`formal/constitutional_invariants.json`) para verificação fail-closed do Seam S6.
    function setExpectedConstitutionalRoot(bytes32 root_) external onlyGovernance {
        bytes32 previous = expectedConstitutionalRoot;
        expectedConstitutionalRoot = root_;
        emit ExpectedConstitutionalRootUpdated(previous, root_);
    }

    /// @notice Configura o digest canônico do manifesto pré-registrado exigido na rota PQ-STARK (`PROOF_SCHEME_PQ_STARK_HASH`).
    function setExpectedPreregManifestDigest(bytes32 digest_) external onlyGovernance {
        bytes32 previous = expectedPreregManifestDigest;
        expectedPreregManifestDigest = digest_;
        emit ExpectedPreregManifestDigestUpdated(previous, digest_);
    }

    /// @notice Configura o verificador canônico do Seam S7 (`ISeamS7`) exigido em conjunção `S3 && S7 -> E_EXEC`.
    function setSeamS7(ISeamS7 verifier_) external onlyGovernance {
        address previous = address(seamS7);
        seamS7 = verifier_;
        emit SeamS7Updated(previous, address(verifier_));
    }

    /// @notice Resolve o `AegisPolicyRegistry` vinculado diretamente ou exposto por `safetyPlane`.
    function resolvePolicyRegistry() public view returns (AegisPolicyRegistry) {
        if (address(policyRegistry) != address(0)) {
            return policyRegistry;
        }
        try IPolicyRegistryProvider(address(safetyPlane)).policyRegistry() returns (AegisPolicyRegistry resolved) {
            return resolved;
        } catch {
            return AegisPolicyRegistry(address(0));
        }
    }

    /// @notice Configura os parâmetros de decaimento monotônico de confiança em ponto fixo (escala 1e18).
    /// @dev O decaimento de confiança somente endurece a execução e nunca relaxa o `SafetyPlane`.
    function setTrustDecayConfig(uint256 lambdaWad_, uint256 minEffectiveTrust_, bool enabled_) external onlyDeployer {
        if (enabled_ && lambdaWad_ == 0) {
            revert InvalidTrustConfig();
        }
        trustDecayLambdaWad = lambdaWad_;
        minEffectiveTrust = minEffectiveTrust_;
        trustEnforcementEnabled = enabled_;
        emit TrustDecayConfigUpdated(lambdaWad_, minEffectiveTrust_, enabled_);
    }

    /// @notice Configura o endereço do atestador autorizado a assinar vouchers off-chain de confiança.
    function setTrustAttestor(address attestor_) external onlyDeployer {
        address previous = trustAttestor;
        trustAttestor = attestor_;
        emit TrustAttestorUpdated(previous, attestor_);
    }

    /// @notice Configura o validador fail-closed de recibos de inferência BitLLM para a camada G4.
    function setBitLlmReceiptValidator(IBitLlmReceiptValidator validator_) external onlyDeployer {
        if (address(validator_) == address(0)) revert ZeroAddress();
        address previous = address(bitLlmReceiptValidator);
        bitLlmReceiptValidator = validator_;
        emit BitLlmReceiptValidatorUpdated(previous, address(validator_));
    }

    /// @notice Registra metadados atestados de confiança (`trustScore`, `lastVerifiedAt`, `evidenceDigest`, `tauLabel`) para um signatário.
    function setAgentTrustAttestation(
        bytes32 signerKey,
        uint256 trustScore,
        uint64 lastVerifiedAt,
        bytes32 evidenceDigest,
        uint8 tauLabel
    ) external onlyDeployer {
        if (
            signerKey == bytes32(0) || lastVerifiedAt == 0 || lastVerifiedAt > block.timestamp
                || tauLabel > TAU_NAO_ENCONTRADO || (trustEnforcementEnabled && evidenceDigest == bytes32(0))
        ) {
            revert InvalidTrustAttestation();
        }
        agentTrust[signerKey] = TrustAttestation({
            trustScore: trustScore,
            lastVerifiedAt: lastVerifiedAt,
            attested: true,
            evidenceDigest: evidenceDigest,
            tauLabel: tauLabel
        });
        emit AgentTrustAttested(signerKey, trustScore, lastVerifiedAt, evidenceDigest, tauLabel);
    }

    /// @notice Calcula `exp(-x)` em aritmética determinística de ponto fixo (escala 1e18).
    /// @dev Usa redução de intervalo `x = k * ln(2) + r` e série de Taylor positiva de `exp(r)`,
    ///      garantindo monotonicidade não crescente em todo o domínio sem overflow ou underflow.
    function expNegWad(uint256 x) public pure returns (uint256) {
        if (x == 0) {
            return TRUST_DECAY_SCALE;
        }
        if (x >= MAX_DECAY_X) {
            return 0;
        }
        uint256 k = x / LN2_WAD;
        uint256 r = x % LN2_WAD;

        uint256 sum = TRUST_DECAY_SCALE;
        uint256 term = TRUST_DECAY_SCALE;
        for (uint256 i = 1; i <= 15; i++) {
            term = (term * r) / (i * TRUST_DECAY_SCALE);
            if (term == 0) {
                break;
            }
            sum += term;
        }

        uint256 expNegR = (TRUST_DECAY_SCALE * TRUST_DECAY_SCALE) / sum;
        return expNegR >> k;
    }

    /// @notice Calcula `effective_trust = trust_score * exp(-lambda * days)` em ponto fixo determinístico.
    /// @dev Sempre satisfaz `effective_trust <= trust_score`, retorna exatamente `trust_score` para `elapsedDays == 0`,
    ///      e decresce monotonicamente conforme `elapsedDays` cresce para `lambdaWad > 0`.
    function computeEffectiveTrust(uint256 trustScore, uint256 lambdaWad, uint256 elapsedDays)
        public
        pure
        returns (uint256)
    {
        if (trustScore == 0) {
            return 0;
        }
        if (elapsedDays == 0 || lambdaWad == 0) {
            return trustScore;
        }
        if (lambdaWad > MAX_DECAY_X / elapsedDays) {
            return 0;
        }
        uint256 x = lambdaWad * elapsedDays;
        uint256 factor = expNegWad(x);
        return Math.mulDiv(trustScore, factor, TRUST_DECAY_SCALE);
    }

    /// @notice Retorna a confiança efetiva atual de um agente atestado no instante `block.timestamp`.
    function getEffectiveTrust(bytes32 signerKey) external view returns (uint256) {
        TrustAttestation storage att = agentTrust[signerKey];
        if (!att.attested || att.lastVerifiedAt == 0 || att.lastVerifiedAt > block.timestamp) {
            return 0;
        }
        if (
            trustEnforcementEnabled
                && (att.evidenceDigest == bytes32(0)
                    || att.tauLabel == TAU_HIPOTESE
                    || att.tauLabel >= TAU_NAO_ENCONTRADO)
        ) {
            return 0;
        }
        uint256 elapsedDays = (block.timestamp - att.lastVerifiedAt) / 1 days;
        return computeEffectiveTrust(att.trustScore, trustDecayLambdaWad, elapsedDays);
    }

    /// @notice Calcula o digest canônico separado por domínio para atestação off-chain de confiança assinada por `trustAttestor`.
    function computeTrustAttestationDigest(
        bytes32 signerKey,
        uint256 trustScore,
        uint64 lastVerifiedAt,
        uint64 expiresAt,
        bytes32 evidenceDigest,
        uint8 tauLabel
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                TRUST_ATTESTATION_DOMAIN,
                block.chainid,
                address(this),
                signerKey,
                trustScore,
                lastVerifiedAt,
                expiresAt,
                evidenceDigest,
                tauLabel
            )
        );
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura da ação Stage 0 vinculada ao `policyEpoch`.
    function computeMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory prompt,
        uint64 policyEpoch
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                proposalHash,
                modelId,
                nonce,
                keccak256(prompt),
                policyEpoch
            )
        );
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `ActionRequestV2`.
    function computeRequestV2MessageHash(ActionRequestV2 memory req) public view returns (bytes32) {
        bytes32 htnDigest = req.workloadId == bytes32(0)
            ? keccak256(abi.encode(req.actionScope, req.planId, req.stepIndex, req.parentReceiptHash, req.policyEpoch))
            : keccak256(
                abi.encode(
                    req.actionScope, req.planId, req.stepIndex, req.parentReceiptHash, req.policyEpoch, req.workloadId
                )
            );
        if (req.preregManifestDigest != bytes32(0)) {
            htnDigest = keccak256(abi.encode(htnDigest, req.preregManifestDigest));
        }
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                req.proposalHash,
                req.modelId,
                req.nonce,
                keccak256(req.prompt),
                req.capabilityFlags,
                req.skillId,
                req.skillHash,
                req.actionType,
                keccak256(bytes(req.dappName)),
                req.proofSchemeId,
                htnDigest
            )
        );
    }

    /// @notice Calcula os dois `proofPublicInputs` canônicos esperados para esquemas não-PQ-STARK,
    ///         vinculando `(messageHash, workloadId)` no corpo escalar do esquema ativo.
    /// @dev `messageHash` já compromete `modelId` em `computeRequestV2MessageHash`.
    ///      Reverte com `InvalidPreregManifestDigest` para `PROOF_SCHEME_PQ_STARK_HASH` (caminho legado sem
    ///      `preregManifestDigest` removido em modo fail-closed) e com `InvalidScheme()` para esquema desconhecido.
    function computeExpectedProofPublicInputs(
        bytes32 proofSchemeId,
        bytes32 messageHash,
        bytes32 modelId,
        bytes32 workloadId
    ) public pure returns (bytes32[] memory expectedInputs) {
        if (proofSchemeId == ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            revert InvalidPreregManifestDigest(bytes32(0), bytes32(0));
        }
        return computeExpectedProofPublicInputs(proofSchemeId, messageHash, modelId, workloadId, bytes32(0));
    }

    /// @notice Calcula os dois `proofPublicInputs` canônicos esperados para um esquema de prova,
    ///         vinculando `(messageHash, modelId, workloadId, preregManifestDigest)` na rota PQ-STARK e
    ///         `(messageHash, workloadId)` nos esquemas BN254/BLS12-381.
    /// @dev Reverte com `InvalidScheme()` quando `proofSchemeId` não possui módulo escalar canônico registrado,
    ///      e com `InvalidPreregManifestDigest` quando `PROOF_SCHEME_PQ_STARK_HASH` recebe `preregManifestDigest == bytes32(0)`.
    function computeExpectedProofPublicInputs(
        bytes32 proofSchemeId,
        bytes32 messageHash,
        bytes32 modelId,
        bytes32 workloadId,
        bytes32 preregManifestDigest
    ) public pure returns (bytes32[] memory expectedInputs) {
        uint256 modulus = _proofSchemeScalarModulus(proofSchemeId);
        if (modulus == 0) {
            revert InvalidScheme();
        }
        expectedInputs = new bytes32[](2);
        if (proofSchemeId == ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            if (preregManifestDigest == bytes32(0)) {
                revert InvalidPreregManifestDigest(bytes32(0), bytes32(0));
            }
            bytes32 tripleCommitment =
                keccak256(abi.encode(PQ_STARK_PREREG_DOMAIN, messageHash, modelId, preregManifestDigest));
            bytes32 workloadPreregCommitment =
                keccak256(abi.encode(PQ_STARK_PREREG_DOMAIN, modelId, workloadId, preregManifestDigest));
            expectedInputs[0] = bytes32(uint256(tripleCommitment) % modulus);
            expectedInputs[1] = bytes32(uint256(workloadPreregCommitment) % modulus);
            return expectedInputs;
        }
        expectedInputs[0] = bytes32(uint256(messageHash) % modulus);
        expectedInputs[1] = bytes32(uint256(workloadId) % modulus);
    }

    function _proofSchemeScalarModulus(bytes32 proofSchemeId) internal pure returns (uint256) {
        if (proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16) {
            return BN254_SCALAR_FIELD;
        }
        if (proofSchemeId == ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return BLS12_381_R;
        }
        if (proofSchemeId == ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return STARK_P;
        }
        return 0;
    }

    function _computeReceiptHashV2(
        ActionRequestV2 memory req,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 proofDigest,
        bytes32 s6ConstitutionalRoot,
        bytes32 s6QuorumDigest
    ) internal view returns (bytes32) {
        bytes memory encoded = abi.encode(
            req.proposalHash,
            req.modelId,
            req.nonce,
            chatSeed,
            replyHash,
            gateVersion,
            policyId,
            req.signatureScheme,
            req.capabilityFlags,
            req.actionType,
            keccak256(bytes(req.dappName)),
            req.skillId,
            req.skillHash,
            req.proofSchemeId,
            proofDigest
        );

        bool hasS6Anchor = s6ConstitutionalRoot != bytes32(0) || s6QuorumDigest != bytes32(0);
        if (hasS6Anchor) {
            encoded = abi.encodePacked(encoded, s6ConstitutionalRoot, s6QuorumDigest);
        }

        if (
            req.actionScope != bytes32(0) || req.planId != bytes32(0) || req.stepIndex != 0
                || req.parentReceiptHash != bytes32(0)
        ) {
            bytes32 htnDigest = keccak256(abi.encode(req.actionScope, req.planId, req.stepIndex, req.parentReceiptHash));
            encoded = abi.encodePacked(encoded, htnDigest);
        }

        return keccak256(encoded);
    }

    function _buildStage0Request(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme,
        uint64 policyEpoch
    ) private pure returns (ActionRequestV2 memory req) {
        req.proposalHash = proposalHash;
        req.modelId = modelId;
        req.nonce = nonce;
        req.prompt = prompt;
        req.signature = signature;
        req.pubkey = pubkey;
        req.signatureScheme = signatureScheme;
        req.policyEpoch = policyEpoch;
    }

    /// @notice Executa uma ação Stage 0 vinculada ao `policyEpoch` delegando integralmente para `_preflightAndExecute`.
    /// @dev Qualquer rejeição (REJECTED_*) retorna imediatamente sem mutar `lastNonce` ou invocar `IChatModel.chat()`.
    ///      Quando `openACRequired == true`, falha fechado no portão G0 com `REJECTED_MISSING_IDENTITY_PROOF`.
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme,
        uint64 policyEpoch
    ) external returns (GateResult memory result) {
        IOpenACVerifier.IdentityProof memory emptyIdentity;
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory emptyBitLlm;
        return _preflightAndExecute(
            _buildStage0Request(proposalHash, modelId, nonce, prompt, signature, pubkey, signatureScheme, policyEpoch),
            false,
            false,
            emptyIdentity,
            false,
            emptyBitLlm
        );
    }

    /// @notice Executa uma ação Stage 0 com prova de identidade OpenAC+ G0 executada antes de G1–G5.
    function executeActionWithIdentity(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme,
        uint64 policyEpoch,
        IOpenACVerifier.IdentityProof calldata identityProof
    ) external returns (GateResult memory result) {
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory emptyBitLlm;
        return _preflightAndExecute(
            _buildStage0Request(proposalHash, modelId, nonce, prompt, signature, pubkey, signatureScheme, policyEpoch),
            false,
            true,
            identityProof,
            false,
            emptyBitLlm
        );
    }

    /// @notice Executa uma requisição tipada versionada V2 delegando integralmente para `_preflightAndExecute`.
    /// @dev Quando `openACRequired == true`, falha fechado no portão G0 com `REJECTED_MISSING_IDENTITY_PROOF`.
    function executeRequestV2(ActionRequestV2 calldata req) external returns (GateResult memory result) {
        IOpenACVerifier.IdentityProof memory emptyIdentity;
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory emptyBitLlm;
        return _preflightAndExecute(req, true, false, emptyIdentity, false, emptyBitLlm);
    }

    /// @notice Executa uma requisição tipada versionada V2 com prova de identidade OpenAC+ G0 antes de G1–G5.
    function executeRequestV2WithIdentity(
        ActionRequestV2 calldata req,
        IOpenACVerifier.IdentityProof calldata identityProof
    ) external returns (GateResult memory result) {
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory emptyBitLlm;
        return _preflightAndExecute(req, true, true, identityProof, false, emptyBitLlm);
    }

    /// @notice Valida um recibo de inferência BitLLM na camada G4 (fail-closed) e ancora o recibo aprovado no
    ///         `WormGraphReceiptAnchor` vinculado, sem mutar `lastNonce` em caso de rejeição.
    function executeActionWithBitLlmReceipt(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme,
        uint64 policyEpoch,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt calldata bitLlmReceipt
    ) external returns (GateResult memory result) {
        IOpenACVerifier.IdentityProof memory emptyIdentity;
        return _preflightAndExecute(
            _buildStage0Request(proposalHash, modelId, nonce, prompt, signature, pubkey, signatureScheme, policyEpoch),
            false,
            false,
            emptyIdentity,
            true,
            bitLlmReceipt
        );
    }

    /// @notice Executa uma requisição tipada V2 (incluindo `ActionType.TOOL_CALL` e `ActionType.STATE_TRANSITION`)
    ///         vinculada a um recibo BitLLM com atestação TEE e política de microkernel, ancorando
    ///         `AttestedEvidentiaryAnchoring` no `WormGraphReceiptAnchor` em modo estritamente fail-closed.
    function executeRequestV2WithBitLlmReceipt(
        ActionRequestV2 calldata req,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt calldata bitLlmReceipt
    ) external returns (GateResult memory result) {
        IOpenACVerifier.IdentityProof memory emptyIdentity;
        return _preflightAndExecute(req, true, false, emptyIdentity, true, bitLlmReceipt);
    }

    /// @dev Pipeline único e canônico de validação pré-voo e execução (G0 -> G1..G5) compartilhado entre todos os entrypoints.
    function _preflightAndExecute(
        ActionRequestV2 memory req,
        bool isV2,
        bool hasIdentity,
        IOpenACVerifier.IdentityProof memory identityProof,
        bool hasBitLlmReceipt,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory bitLlmReceipt
    ) internal returns (GateResult memory result) {
        bytes32 signerKey = keccak256(abi.encodePacked(req.signatureScheme, req.pubkey));
        bytes32 messageHash = isV2
            ? computeRequestV2MessageHash(req)
            : computeMessageHash(req.proposalHash, req.modelId, req.nonce, req.prompt, req.policyEpoch);

        // 0. Portão de identidade OpenAC+ G0 (executado estritamente ANTES de Seam S6 e G1–G5, em modo fail-closed)
        _ExecutionDigests memory digests;
        digests.enforceG0 = openACRequired || hasIdentity;
        if (digests.enforceG0) {
            (bool g0Ok, bytes32 g0Reason) = _verifyIdentityG0(hasIdentity, identityProof, messageHash);
            if (!g0Ok) {
                return _shortCircuitGFail(g0Reason, req.proposalHash);
            }
        }

        // 0.5. Seam S6 — Enforcement constitucional L7 e âncora axiomática (executado ANTES de M1 em modo fail-closed)
        if (seamS6Required || address(seamS6) != address(0)) {
            bool s6Ok;
            bytes32 s6Reason;
            (s6Ok, s6Reason, digests.s6ConstitutionalRoot, digests.s6QuorumDigest) =
                _evaluateSeamS6(req.proposalHash, req.modelId, signerKey);
            if (!s6Ok) {
                return _shortCircuitGFail(s6Reason, req.proposalHash);
            }
        }

        // 1. Verificação única do plano de segurança (M1: inclui heartbeat TTL Juno x/clock v2 e actionScope em V2)
        {
            (bool allowed, bytes32 safetyReason) = _evaluateSafetyPlane(req, signerKey, isV2);
            if (!allowed) {
                return _shortCircuitGFail(safetyReason, req.proposalHash);
            }
        }

        // 1a. Validação obrigatória fail-closed da época de política do SafetyPlane (antes de assinatura e chat())
        {
            (bool epochOk, bytes32 epochReason) = _verifyPolicyEpoch(req.policyEpoch);
            if (!epochOk) {
                return _shortCircuitGFail(epochReason, req.proposalHash);
            }
        }

        // 2. Verificação de assinatura via tabela leve de despacho
        {
            (bool validSig, bytes32 verifyReason) =
                _verifySignature(messageHash, req.signature, req.pubkey, req.signatureScheme);
            if (!validSig) {
                return _shortCircuitGFail(verifyReason, req.proposalHash);
            }
        }

        // 3. Endurecimento por decaimento monotônico de confiança atestada (fail-closed)
        {
            (bool trustOk, bytes32 trustReason) = _verifyAttestedTrust(signerKey);
            if (!trustOk) {
                return _shortCircuitGFail(trustReason, req.proposalHash);
            }
        }

        // 4. Verificação monotônica de nonce por signatário + esquema
        if (req.nonce <= lastNonce[signerKey]) {
            return _shortCircuitGFail(ReasonCodes.REJECTED_REPLAY_NONCE, req.proposalHash);
        }

        // 5. Validação de capacidades V2 (skill pin / ação tipada; TOOL_CALL e STATE_TRANSITION exigem verificação fail-closed obrigatória)
        if (isV2) {
            if ((req.capabilityFlags & ~CAP_KNOWN_MASK) != 0) {
                return _shortCircuitGFail(ReasonCodes.REJECTED_POLICY_VIOLATION, req.proposalHash);
            }
            bool hasSkillPin = (req.capabilityFlags & CAP_SKILL_PIN) != 0;
            bool hasTypedAction = (req.capabilityFlags & CAP_TYPED_ACTION) != 0;
            bool requiresPinnedAuthorization =
                req.actionType == ActionType.TOOL_CALL || req.actionType == ActionType.STATE_TRANSITION;
            if (requiresPinnedAuthorization && !hasSkillPin && !hasTypedAction) {
                return _shortCircuitGFail(ReasonCodes.REJECTED_UNPINNED_SKILL, req.proposalHash);
            }
            if (req.actionType == ActionType.STATE_TRANSITION && req.actionScope == bytes32(0)) {
                return _shortCircuitGFail(ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH, req.proposalHash);
            }
            if (hasSkillPin) {
                (bool skillAllowed, bytes32 skillReason) = _verifyAegisSkill(req.skillId, req.skillHash);
                if (!skillAllowed) {
                    return _shortCircuitGFail(skillReason, req.proposalHash);
                }
            }
            if (hasTypedAction) {
                (bool typedSkillValid, bytes32 typedSkillReason) =
                    _verifySkillPin(req.actionType, req.dappName, req.skillHash);
                if (!typedSkillValid) {
                    return _shortCircuitGFail(typedSkillReason, req.proposalHash);
                }
            }
            if (req.planId != bytes32(0)) {
                if (planHalted[req.planId]) {
                    return _shortCircuitGFail(ReasonCodes.REJECTED_PLAN_HALTED, req.proposalHash);
                }
                if (address(htnStepVerifier) != address(0)) {
                    (bool oodAllowed, bytes32 oodReason) = _verifyOodHorizon(req);
                    if (!oodAllowed) {
                        _haltPlanHorizon(req.planId, req.stepIndex, oodReason, req.proposalHash, req.modelId);
                        return _shortCircuitGFail(oodReason, req.proposalHash);
                    }
                    (bool compAllowed, bytes32 compReason) = _verifyCompositionalTrajectory(req);
                    if (!compAllowed) {
                        _haltPlanHorizon(req.planId, req.stepIndex, compReason, req.proposalHash, req.modelId);
                        return _shortCircuitGFail(compReason, req.proposalHash);
                    }
                }
            }
            if ((req.capabilityFlags & CAP_HTN_STEP) != 0) {
                (bool htnAllowed, bytes32 htnReason) = _verifyHtnStep(req.planId, req.stepIndex, req.parentReceiptHash);
                if (!htnAllowed) {
                    return _shortCircuitGFail(htnReason, req.proposalHash);
                }
            }
        }

        // 6. Resolução do modelo via ModelRegistry (S3), bloqueio fail-closed de modelo refutado e política do esquema de prova
        address modelAddr = modelRegistry.resolve(req.modelId);
        if (modelAddr == address(0)) {
            return _shortCircuitGFail(ReasonCodes.REJECTED_UNKNOWN_MODEL, req.proposalHash);
        }
        if (modelRegistry.isModelRefuted(req.modelId)) {
            return _shortCircuitGFail(ReasonCodes.REJECTED_MODEL_REFUTED, req.proposalHash);
        }
        if (modelRegistry.isOpenWeightAdvisoryOnly(req.modelId)) {
            return _shortCircuitGFail(ReasonCodes.REJECTED_OPEN_WEIGHT_ADVISORY_ONLY, req.proposalHash);
        }

        digests.hasProofEnvelope = isV2 && ((req.capabilityFlags & CAP_PROOF_ENVELOPE) != 0);
        digests.hasDualFactor = isV2 && ((req.capabilityFlags & CAP_DUAL_FACTOR_BN254_TEE) != 0);
        bytes32 agencyProofDigest;
        {
            bool agencyOk;
            bytes32 agencyReason;
            (agencyOk, agencyReason, agencyProofDigest) =
                _enforceAgencyThreshold(req, messageHash, digests.hasProofEnvelope, digests.hasDualFactor);
            if (!agencyOk) {
                return _shortCircuitGFail(agencyReason, req.proposalHash);
            }
        }
        {
            (bool agencyOk, bytes32 agencyReason) = _checkAgencyThreshold(
                req.modelId, req.actionType, isV2, digests.hasProofEnvelope, digests.hasDualFactor, hasBitLlmReceipt
            );
            if (!agencyOk) {
                return _shortCircuitGFail(agencyReason, req.proposalHash);
            }
        }
        {
            (bool schemeOk, bytes32 schemeReason) =
                _checkModelProofScheme(req.modelId, digests.hasProofEnvelope || digests.hasDualFactor);
            if (!schemeOk) {
                return _shortCircuitGFail(schemeReason, req.proposalHash);
            }
        }

        {
            bool hvOk;
            bytes32 hvReason;
            bytes32 hvProofDigest;
            (hvOk, hvReason, hvProofDigest) =
                _verifyHighValueProof(req, messageHash, digests.hasProofEnvelope, digests.hasDualFactor);
            if (!hvOk) {
                return _shortCircuitGFail(hvReason, req.proposalHash);
            }
            digests.proofDigest = hvProofDigest != bytes32(0) ? hvProofDigest : agencyProofDigest;
        }

        // 6a. G4: Validação fail-closed do recibo de inferência BitLLM e exigência de ancoragem probatória atestada
        bool hasV2ProofAttestation = digests.hasProofEnvelope || digests.hasDualFactor;
        bool requiresAttestedAnchoring = classifyAgencyThreshold(req.actionType)
                == AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE
            && (hasBitLlmReceipt || (_isOpenWeightModel(req.modelId) && !hasV2ProofAttestation));
        if (requiresAttestedAnchoring && (!hasBitLlmReceipt || address(receiptAnchor) == address(0))) {
            revert MissingAttestedEvidentiaryAnchor();
        }
        if (hasBitLlmReceipt) {
            bool bitLlmOk;
            bytes32 bitLlmReason;
            (bitLlmOk, bitLlmReason, digests.bitLlmReceiptDigest) =
                _validateBitLlmReceipt(req.proposalHash, req.modelId, bitLlmReceipt);
            if (!bitLlmOk) {
                return _shortCircuitGFail(bitLlmReason, req.proposalHash);
            }
        }

        // 6b. Conjunção obrigatória `S3 && S7 -> E_EXEC` via `ISeamS7.verifySeamS7` (fail-closed -> `G_FAIL`)
        {
            bool s7Ok;
            bytes32 s7Reason;
            (s7Ok, s7Reason, digests.seamS7Digest) =
                _verifySeamS7(req.proposalHash, req.modelId, messageHash, signerKey);
            if (!s7Ok) {
                return _shortCircuitGFail(s7Reason, req.proposalHash);
            }
        }

        // 6c. Consumo pós-autenticação do orçamento de ações no SafetyPlane
        {
            (bool budgetAllowed, bytes32 budgetReason) =
                safetyPlane.consumeActionBudget(req.proposalHash, req.modelId, signerKey);
            if (!budgetAllowed) {
                return _shortCircuitGFail(budgetReason, req.proposalHash);
            }
        }

        // 7. Consumo atômico do nullifier G0, registro do nonce monotônico e invocação de IChatModel.chat(bytes) (`E_EXEC`) com teto de gás maxGas (fail-closed)
        if (digests.enforceG0) {
            (bool consumed, bytes32 consumeReason) = _consumeIdentityG0(identityProof, messageHash);
            if (!consumed) {
                return _shortCircuitGFail(consumeReason, req.proposalHash);
            }
        }
        uint256 previousNonce = lastNonce[signerKey];
        lastNonce[signerKey] = req.nonce;

        if (hasBitLlmReceipt) {
            digests.chatSeed = digests.bitLlmReceiptDigest;
            digests.replyHash = bitLlmReceipt.responseSha256;
            digests.replyBytes = bitLlmReceipt.responseBytes;
        } else {
            (bool maxGasOk, uint256 maxGas) = _resolveMaxGas(req.modelId);
            if (!maxGasOk || maxGas == 0) {
                lastNonce[signerKey] = previousNonce;
                return _shortCircuitGFail(ReasonCodes.REJECTED_MAX_GAS_UNSET, req.proposalHash);
            }
            (bool chatOk, IChatModel.Answer memory answer, uint256 gasUsed) =
                _invokeChatModel(modelAddr, req.prompt, maxGas);
            if (!chatOk) {
                lastNonce[signerKey] = previousNonce;
                return _shortCircuitGFail(ReasonCodes.REJECTED_GAS_LIMIT_EXCEEDED, req.proposalHash);
            }
            ISafetyPlaneV2(address(safetyPlane)).recordGasConsumption(req.modelId, gasUsed);
            digests.chatSeed = answer.seed;
            digests.chatGasUsed = gasUsed;
            digests.replyHash = keccak256(answer.reply);
            digests.replyBytes = answer.reply;
        }
        lastTerminalState = ReasonCodes.APPROVED;
        lastFailureCause = bytes32(0);
        proposalTerminalState[req.proposalHash] = ReasonCodes.APPROVED;
        proposalFailureCause[req.proposalHash] = bytes32(0);

        // 8. Ancoragem do recibo (Stage 0 8-field ou V2 com metadados HTN e âncora Seam S6)
        bytes32 receiptHash = _computeAndEmitReceipt(req, isV2, digests);

        if (hasBitLlmReceipt) {
            // forge-lint: disable-next-line(reentrancy-events)
            emit BitLlmReceiptAnchored(
                receiptHash,
                req.proposalHash,
                req.modelId,
                digests.bitLlmReceiptDigest,
                bitLlmReceipt.weights,
                bitLlmReceipt.accountedTokens
            );
        }

        if (digests.hasProofEnvelope || digests.hasDualFactor) {
            // forge-lint: disable-next-line(reentrancy-events)
            emit HighValueActionVerified(
                receiptHash, req.modelId, req.proofSchemeId, digests.proofDigest, req.preregManifestDigest
            );
        }

        if (digests.enforceG0) {
            // forge-lint: disable-next-line(reentrancy-events)
            emit IdentityProofVerified(
                receiptHash, identityProof.nullifier, identityProof.issuerId, identityProof.merkleRoot
            );
        }

        receiptSeamS7Digest[receiptHash] = digests.seamS7Digest;

        if (requiresAttestedAnchoring) {
            if (
                address(receiptAnchor) == address(0) || !hasBitLlmReceipt || bitLlmReceipt.teeQuoteHash == bytes32(0)
                    || bitLlmReceipt.microkernelPolicyHash == bytes32(0)
            ) {
                revert MissingAttestedEvidentiaryAnchor();
            }
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, req.modelId, digests.chatSeed);
            assert(anchoredSeq > 0 && newMmrRoot != bytes32(0) && (anchoredSeq == 1 || parentHash != bytes32(0)));
            receiptEvidentiaryAnchoring[receiptHash] = AttestedEvidentiaryAnchoring({
                receiptHash: receiptHash,
                modelWeightsHash: bitLlmReceipt.weights,
                teeQuoteHash: bitLlmReceipt.teeQuoteHash,
                microkernelPolicyHash: bitLlmReceipt.microkernelPolicyHash,
                anchoredSeq: anchoredSeq,
                mmrRoot: newMmrRoot
            });
            // forge-lint: disable-next-line(reentrancy-events)
            emit AttestedEvidentiaryAnchored(
                receiptHash,
                req.modelId,
                bitLlmReceipt.weights,
                bitLlmReceipt.teeQuoteHash,
                bitLlmReceipt.microkernelPolicyHash,
                anchoredSeq,
                newMmrRoot
            );
        } else if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, req.modelId, digests.chatSeed);
            assert(anchoredSeq > 0 && newMmrRoot != bytes32(0) && (anchoredSeq == 1 || parentHash != bytes32(0)));
        }

        if (isV2 && (req.capabilityFlags & CAP_HTN_STEP) != 0) {
            htnStepVerifier.recordStep(req.planId, req.stepIndex, receiptHash);
        }
        if (isV2 && req.planId != bytes32(0) && address(htnStepVerifier) != address(0)) {
            _recordCompositionalTrajectory(req, receiptHash);
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: digests.chatSeed,
            replyHash: digests.replyHash,
            reply: digests.replyBytes
        });
    }

    /// @dev Indica se `modelId` é classificado como modelo open-weight no `ModelRegistry`
    ///      (via `modelWeightsHash`, `openWeightSpec.isOpenWeight` ou `isOpenWeightAdvisoryOnly`).
    function _isOpenWeightModel(bytes32 modelId) internal view returns (bool) {
        try modelRegistry.modelWeightsHash(modelId) returns (bytes32 weightsHash) {
            if (weightsHash != bytes32(0)) {
                return true;
            }
        } catch {}
        try modelRegistry.openWeightSpec(modelId) returns (ModelRegistry.OpenWeightSpec memory spec) {
            if (spec.isOpenWeight) {
                return true;
            }
        } catch {}
        try modelRegistry.isOpenWeightAdvisoryOnly(modelId) returns (bool advisoryOnly) {
            if (advisoryOnly) {
                return true;
            }
        } catch {}
        return false;
    }

    /// @dev Valida o recibo BitLLM na camada G4 em modo estritamente fail-closed.
    function _validateBitLlmReceipt(
        bytes32 proposalHash,
        bytes32 modelId,
        IBitLlmReceiptValidator.BitLlmInferenceReceipt memory bitLlmReceipt
    ) internal view returns (bool ok, bytes32 reasonCode, bytes32 digest) {
        address validatorAddr = address(bitLlmReceiptValidator);
        if (validatorAddr == address(0) || validatorAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
        }

        try bitLlmReceiptValidator.validateInferenceReceipt(
            modelRegistry, proposalHash, modelId, bitLlmReceipt
        ) returns (
            bool validReceipt, bytes32 receiptReason, bytes32 computedDigest
        ) {
            if (!validReceipt) {
                return (
                    false,
                    receiptReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_INFERENCE_RECEIPT : receiptReason,
                    bytes32(0)
                );
            }
            return (true, ReasonCodes.APPROVED, computedDigest);
        } catch {
            return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
        }
    }

    /// @dev Avalia o Seam S6 (L7) em modo estritamente fail-closed antes de `ISafetyPlane.evaluateAction`.
    function _evaluateSeamS6(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        internal
        returns (bool allowed, bytes32 reasonCode, bytes32 s6Root, bytes32 s6QuorumDigest)
    {
        address s6Addr = address(seamS6);
        if (s6Addr == address(0) || s6Addr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE, bytes32(0), bytes32(0));
        }

        try seamS6.evaluateSeamS6(proposalHash, modelId, signerKey) returns (ISeamS6.SeamS6Evaluation memory eval) {
            if (eval.constitutionalRoot == bytes32(0)) {
                return (false, ReasonCodes.REJECTED_AXIOMATIC_INVARIANT, bytes32(0), eval.quorumDigest);
            }
            if (expectedConstitutionalRoot != bytes32(0) && eval.constitutionalRoot != expectedConstitutionalRoot) {
                return (false, ReasonCodes.REJECTED_AXIOMATIC_INVARIANT, eval.constitutionalRoot, eval.quorumDigest);
            }
            if (!eval.allowed) {
                bytes32 code =
                    eval.reasonCode == bytes32(0) ? ReasonCodes.REJECTED_AXIOMATIC_INVARIANT : eval.reasonCode;
                return (false, code, eval.constitutionalRoot, eval.quorumDigest);
            }
            return (true, ReasonCodes.APPROVED, eval.constitutionalRoot, eval.quorumDigest);
        } catch {
            return (false, ReasonCodes.REJECTED_SEAM_S6_UNAVAILABLE, bytes32(0), bytes32(0));
        }
    }

    /// @notice Classifica `ActionType` na fronteira de agência (`AgencyThreshold`) em modo fail-closed.
    /// @dev Invariante canônica de interface (OW-G2 / OW-G3):
    ///      - Apenas `ActionType.CHAT` é classificado como `AgencyThreshold.EPISTEMIC_ADVISORY`.
    ///      - Toda outra `ActionType` (incluindo `ActionType.TOOL_CALL` e `ActionType.STATE_TRANSITION`)
    ///        é classificada como `AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE` e DEVE exigir
    ///        obrigatoriamente OW-G2 (`CAP_PROOF_ENVELOPE`, `CAP_DUAL_FACTOR_BN254_TEE` ou recibo
    ///        BitLLM/TEE válido) e OW-G3 (`AttestedEvidentiaryAnchoring` via `WormGraphReceiptAnchor`)
    ///        para modelos open-weight, sem filtros ad-hoc por variante.
    function classifyAgencyThreshold(ActionType actionType) public pure returns (AgencyThreshold) {
        if (actionType == ActionType.CHAT) {
            return AgencyThreshold.EPISTEMIC_ADVISORY;
        }
        return AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE;
    }

    /// @dev Enforcement fail-closed da fronteira `AgencyThreshold` para modelos open-weight.
    ///      Consulta `modelRegistry.openWeightSpec(req.modelId)` e rejeita toda ação classificada em
    ///      `AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE` (`TOOL_CALL` e `STATE_TRANSITION`) quando
    ///      `allowedInterface == EPISTEMIC_ONLY` ou quando não houver atestação TEE + recibo
    ///      probatório válido (independentemente de `capabilityFlags` opt-in).
    function _enforceAgencyThreshold(
        ActionRequestV2 memory req,
        bytes32 messageHash,
        bool hasProofEnvelope,
        bool hasDualFactor
    ) internal view returns (bool ok, bytes32 reasonCode, bytes32 proofDigest) {
        if (classifyAgencyThreshold(req.actionType) != AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE) {
            return (true, ReasonCodes.APPROVED, bytes32(0));
        }
        ModelRegistry.OpenWeightSpec memory spec = modelRegistry.openWeightSpec(req.modelId);
        if (spec.allowedInterface == ModelRegistry.AllowedInterface.EPISTEMIC_ONLY) {
            return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED, bytes32(0));
        }
        if (!spec.isOpenWeight) {
            return (true, ReasonCodes.APPROVED, bytes32(0));
        }
        if (hasDualFactor) {
            if (req.dualFactor.teeAttestation.length == 0) {
                return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED, bytes32(0));
            }
            return (true, ReasonCodes.APPROVED, bytes32(0));
        }
        if (hasProofEnvelope) {
            if (req.teeAttestation.length == 0 || req.proofEnvelope.length == 0) {
                return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED, bytes32(0));
            }
            return (true, ReasonCodes.APPROVED, bytes32(0));
        }
        if (req.teeAttestation.length == 0 || req.proofEnvelope.length == 0) {
            return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED, bytes32(0));
        }
        (bool envelopeOk,, bytes32 computedDigest) = _verifyProofEnvelopeCapability(req, messageHash);
        if (!envelopeOk) {
            return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED, bytes32(0));
        }
        return (true, ReasonCodes.APPROVED, computedDigest);
    }

    /// @dev Costura interna única de verificação para ações de alto valor (`CAP_PROOF_ENVELOPE` e
    ///      `CAP_DUAL_FACTOR_BN254_TEE`), garantindo fail-closed consistente no caminho canônico `ActionRequestV2`.
    function _verifyHighValueProof(
        ActionRequestV2 memory req,
        bytes32 messageHash,
        bool hasProofEnvelope,
        bool hasDualFactor
    ) internal view returns (bool ok, bytes32 reasonCode, bytes32 proofDigest) {
        if (hasProofEnvelope) {
            (bool envelopeOk, bytes32 envelopeReason, bytes32 computedDigest) =
                _verifyProofEnvelopeCapability(req, messageHash);
            if (!envelopeOk) {
                return (false, envelopeReason, bytes32(0));
            }
            proofDigest = computedDigest;
        }

        if (hasDualFactor) {
            bytes32 boundScheme = modelRegistry.proofSchemeOf(req.modelId);
            if (
                boundScheme != bytes32(0) && boundScheme != ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                    && boundScheme != ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
            ) {
                return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, bytes32(0));
            }
            if (req.proofSchemeId != bytes32(0)) {
                if (
                    req.proofSchemeId != ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                        && req.proofSchemeId != ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
                ) {
                    return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, bytes32(0));
                }
                if (boundScheme != bytes32(0) && boundScheme != req.proofSchemeId) {
                    return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, bytes32(0));
                }
            }
            bytes32 bn254SchemeId = req.proofSchemeId != bytes32(0)
                ? req.proofSchemeId
                : (boundScheme != bytes32(0) ? boundScheme : ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1);
            (bool bn254Active, bytes32 bn254Reason,) = modelRegistry.evaluateProofScheme(bn254SchemeId);
            if (!bn254Active) {
                return (
                    false,
                    bn254Reason == bytes32(0) ? ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME : bn254Reason,
                    bytes32(0)
                );
            }
            (bool dfOk, bytes32 dfReason) =
                _verifyDualFactor(bn254SchemeId, messageHash, req.workloadId, req.dualFactor);
            if (!dfOk) {
                return (false, dfReason, bytes32(0));
            }
            if (!hasProofEnvelope) {
                proofDigest = keccak256(abi.encode(req.dualFactor));
            }
        }

        return (true, ReasonCodes.APPROVED, proofDigest);
    }

    function _verifyProofEnvelopeCapability(ActionRequestV2 memory req, bytes32 messageHash)
        internal
        view
        returns (bool ok, bytes32 reasonCode, bytes32 proofDigest)
    {
        bytes32 boundScheme = modelRegistry.modelProofScheme(req.modelId);
        if (boundScheme != bytes32(0) && boundScheme != req.proofSchemeId) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, bytes32(0));
        }
        (bool schemeActive, bytes32 schemeReason,) = modelRegistry.evaluateProofScheme(req.proofSchemeId);
        if (!schemeActive) {
            return (false, schemeReason, bytes32(0));
        }
        if (address(proofSchemeRouter) == address(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, bytes32(0));
        }
        if (req.teeAttestation.length == 0) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION, bytes32(0));
        }
        if (address(teeAttestationVerifier) == address(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION, bytes32(0));
        }
        if (_proofSchemeScalarModulus(req.proofSchemeId) == 0) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME, bytes32(0));
        }
        if (req.proofSchemeId == ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            if (req.preregManifestDigest == bytes32(0)) {
                return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
            }
            bytes32 expectedManifest = expectedPreregManifestDigest;
            if (expectedManifest != bytes32(0) && req.preregManifestDigest != expectedManifest) {
                return (false, ReasonCodes.REJECTED_INDETERMINATE, bytes32(0));
            }
        }
        if (req.workloadId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH, bytes32(0));
        }
        bytes32[] memory expectedInputs = computeExpectedProofPublicInputs(
            req.proofSchemeId, messageHash, req.modelId, req.workloadId, req.preregManifestDigest
        );
        if (req.proofPublicInputs.length != 2 || req.proofPublicInputs[0] != expectedInputs[0]) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF, bytes32(0));
        }
        if (req.proofPublicInputs[1] != expectedInputs[1]) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH, bytes32(0));
        }
        (bool proofOk, bytes32 proofReason) =
            proofSchemeRouter.verifyProofEnvelope(req.proofSchemeId, req.proofEnvelope, req.proofPublicInputs);
        if (!proofOk) {
            return (false, proofReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : proofReason, bytes32(0));
        }
        proofDigest = keccak256(abi.encode(req.proofEnvelope, req.proofPublicInputs));
        (bool teeOk, bytes32 teeReason) = teeAttestationVerifier.verifyTeeAttestation(
            req.proofSchemeId, messageHash, proofDigest, req.workloadId, req.teeAttestation
        );
        if (!teeOk) {
            return
                (false, teeReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION : teeReason, bytes32(0));
        }
        return (true, ReasonCodes.APPROVED, proofDigest);
    }

    function _verifyAttestedTrust(bytes32 signerKey) internal view returns (bool ok, bytes32 reasonCode) {
        if (!trustEnforcementEnabled) {
            return (true, ReasonCodes.APPROVED);
        }
        TrustAttestation storage att = agentTrust[signerKey];
        if (
            !att.attested || att.evidenceDigest == bytes32(0) || att.tauLabel == TAU_HIPOTESE
                || att.tauLabel >= TAU_NAO_ENCONTRADO
        ) {
            return (false, ReasonCodes.REJECTED_LOW_TRUST);
        }
        return _evaluateTrustScore(att.trustScore, att.lastVerifiedAt);
    }

    function _evaluateTrustScore(uint256 trustScore, uint64 lastVerifiedAt)
        internal
        view
        returns (bool ok, bytes32 reasonCode)
    {
        if (lastVerifiedAt == 0 || lastVerifiedAt > block.timestamp || trustDecayLambdaWad == 0) {
            return (false, ReasonCodes.REJECTED_LOW_TRUST);
        }
        uint256 elapsedDays = (block.timestamp - lastVerifiedAt) / 1 days;
        uint256 effectiveTrust = computeEffectiveTrust(trustScore, trustDecayLambdaWad, elapsedDays);
        if (effectiveTrust < minEffectiveTrust) {
            return (false, ReasonCodes.REJECTED_LOW_TRUST);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Verifica em modo fail-closed o pin de skill para ações `ActionType.TOOL_CALL` e
    ///      `ActionType.STATE_TRANSITION` no `AegisPolicyRegistry`.
    function _verifySkillPin(ActionType actionType, string memory dappName, bytes32 skillHash)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (actionType != ActionType.TOOL_CALL && actionType != ActionType.STATE_TRANSITION) {
            return (true, ReasonCodes.APPROVED);
        }
        if (bytes(dappName).length == 0) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
        return _verifyAegisSkill(keccak256(bytes(dappName)), skillHash);
    }

    /// @dev Valida `(skillId, skillHash)` em modo fail-closed no `AegisPolicyRegistry` resolvido.
    function _verifyAegisSkill(bytes32 skillId, bytes32 skillHash)
        internal
        view
        returns (bool allowed, bytes32 reasonCode)
    {
        AegisPolicyRegistry registry = resolvePolicyRegistry();
        address registryAddr = address(registry);
        if (registryAddr == address(0) || registryAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }

        try registry.verifySkill(skillId, skillHash) returns (bool ok, bytes32 reason) {
            if (!ok) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_UNPINNED_SKILL : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
    }

    function _verifySignature(bytes32 messageHash, bytes memory signature, bytes memory pubkey, bytes32 signatureScheme)
        private
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme == ReasonCodes.SCHEME_EIP1271) {
            return _verifyEip1271(messageHash, signature, pubkey);
        }

        if (signatureScheme == ReasonCodes.SCHEME_P256_SECP256R1) {
            if (rip7212Enabled || p256StylusVerifier != address(0)) {
                return _verifyP256(messageHash, signature, pubkey);
            }
            address p256Verifier = verifiers[signatureScheme];
            if (p256Verifier != address(0)) {
                return ISignatureVerifier(p256Verifier).verify(messageHash, signature, pubkey, signatureScheme);
            }
            return signatureVerifier.verify(messageHash, signature, pubkey, signatureScheme);
        }

        address verifier = verifiers[signatureScheme];
        if (verifier == address(0)) {
            return signatureVerifier.verify(messageHash, signature, pubkey, signatureScheme);
        }

        return ISignatureVerifier(verifier).verify(messageHash, signature, pubkey, signatureScheme);
    }

    function _staticcallWord32(uint256 gasCap, address target, bytes memory payload)
        private
        view
        returns (bool ok, bytes32 word)
    {
        uint256 returnSize;
        assembly ("memory-safe") {
            ok := staticcall(gasCap, target, add(payload, 0x20), mload(payload), 0x00, 0x20)
            returnSize := returndatasize()
            if eq(returnSize, 0x20) {
                word := mload(0x00)
            }
        }
        if (!ok || returnSize != 32) {
            return (false, bytes32(0));
        }
    }

    /// @dev Verificação inline EIP-1271 com staticcall limitado por gás e imune a return-bomb.
    function _verifyEip1271(bytes32 messageHash, bytes memory signature, bytes memory pubkey)
        private
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (pubkey.length != 20) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // Conversão segura para address porque pubkey.length == 20 foi validado acima.
        address wallet;
        assembly ("memory-safe") {
            wallet := shr(96, mload(add(pubkey, 0x20)))
        }
        if (wallet == address(0) || wallet.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        bytes memory payload = abi.encodeWithSelector(IERC1271.isValidSignature.selector, messageHash, signature);
        (bool callOk, bytes32 returnedWord) = _staticcallWord32(EIP1271_GAS_CAP, wallet, payload);
        if (!callOk || returnedWord != bytes32(EIP1271_MAGIC_VALUE)) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Verificação P-256 com normalização low-s, checagem canônica de coordenadas,
    ///      caminho rápido opcional RIP-7212 (0x0100) e fallback para P256StylusVerifier.
    function _verifyP256(bytes32 messageHash, bytes memory signature, bytes memory pubkey)
        private
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (signature.length != 64 || pubkey.length != 64) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        bytes32 r;
        bytes32 s;
        bytes32 qx;
        bytes32 qy;
        assembly ("memory-safe") {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            qx := mload(add(pubkey, 0x20))
            qy := mload(add(pubkey, 0x40))
        }

        // Defesa em profundidade: exige 1 <= r < N, low-s (1 <= s <= N/2) e coordenadas canônicas < P.
        if (
            uint256(r) == 0 || uint256(r) >= P256_N || uint256(s) == 0 || uint256(s) > P256_HALF_N
                || uint256(qx) >= P256_P || uint256(qy) >= P256_P || (qx == bytes32(0) && qy == bytes32(0))
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // Caminho rápido opcional RIP-7212 (0x0100) quando habilitado na cadeia.
        if (rip7212Enabled) {
            bytes memory precompileInput = abi.encode(messageHash, r, s, qx, qy);
            (bool precompileOk, bytes32 precompileWord) =
                _staticcallWord32(gasleft(), RIP7212_PRECOMPILE, precompileInput);
            if (precompileOk) {
                if (uint256(precompileWord) == 1) {
                    return (true, ReasonCodes.APPROVED);
                }
                return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
            }
        }

        address stylusVerifier = p256StylusVerifier;
        if (stylusVerifier == address(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        bytes memory stylusCalldata =
            abi.encodeWithSelector(IP256StylusVerifier.verify.selector, messageHash, r, s, qx, qy);
        (bool stylusOk, bytes32 stylusWord) = _staticcallWord32(P256_STYLUS_GAS_CAP, stylusVerifier, stylusCalldata);
        if (!stylusOk || uint256(stylusWord) != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Enforça o `AgencyThreshold` (OW-G2) em modo fail-closed: modelos registrados como open-weight
    ///      (`modelRegistry.modelWeightsHash(modelId) != bytes32(0)`) em qualquer `ActionType` classificada
    ///      como `AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE` (`TOOL_CALL` e `STATE_TRANSITION`) exigem
    ///      obrigatoriamente `CAP_PROOF_ENVELOPE`, `CAP_DUAL_FACTOR_BN254_TEE` ou recibo BitLLM/TEE.
    function _checkAgencyThreshold(
        bytes32 modelId,
        ActionType actionType,
        bool isV2,
        bool hasProofEnvelope,
        bool hasDualFactor,
        bool hasBitLlmReceipt
    ) internal view returns (bool ok, bytes32 reasonCode) {
        if (
            !isV2 || classifyAgencyThreshold(actionType) != AgencyThreshold.INFRASTRUCTURAL_EXECUTABLE
                || hasBitLlmReceipt
        ) {
            return (true, ReasonCodes.APPROVED);
        }
        bytes32 weightsHash;
        try modelRegistry.modelWeightsHash(modelId) returns (bytes32 w) {
            weightsHash = w;
        } catch {
            if (!hasProofEnvelope && !hasDualFactor) {
                return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
            }
            return (true, ReasonCodes.APPROVED);
        }
        if (weightsHash == bytes32(0)) {
            return (true, ReasonCodes.APPROVED);
        }
        if (!hasProofEnvelope && !hasDualFactor) {
            if (address(receiptAnchor) != address(0) && address(bitLlmReceiptValidator) != address(0)) {
                revert MissingAttestedEvidentiaryAnchor();
            }
            return (false, ReasonCodes.REASON_AGENCY_THRESHOLD_DENIED);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Verifica o ciclo de vida do `proofSchemeId` do modelo em modo fail-closed.
    ///      Se o esquema estiver `DEPRECATED` ou `REVOKED` (não `ACTIVE`), retorna `REJECTED_DEPRECATED_PROOF_SCHEME`.
    ///      Se o esquema exigir duplo fator e a chamada não fornecer prova dupla (`hasDualFactor == false`),
    ///      retorna `REJECTED_MISSING_TEE_ATTESTATION`.
    function _checkModelProofScheme(bytes32 modelId, bool hasDualFactor)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        bytes32 schemeId = modelRegistry.proofSchemeOf(modelId);
        if (schemeId == bytes32(0)) {
            return (true, ReasonCodes.APPROVED);
        }
        (bool active, bytes32 schemeReason, bool requiresTee) = modelRegistry.evaluateProofScheme(schemeId);
        if (!active) {
            return (false, schemeReason == bytes32(0) ? ReasonCodes.REJECTED_DEPRECATED_PROOF_SCHEME : schemeReason);
        }
        if (!hasDualFactor && (requiresTee || modelRegistry.proofSchemeRequiresDualFactor(schemeId))) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Exige verificação simultânea de prova BN254 Groth16 e atestação TEE WAVS/SGX
    ///      vinculadas ao mesmo digest `messageHash` e ao mesmo `workloadId` não nulo. Falha fechada em qualquer erro.
    function _verifyDualFactor(
        bytes32 proofSchemeId,
        bytes32 messageHash,
        bytes32 requestWorkloadId,
        DualFactorProof memory dualFactor
    ) internal view returns (bool valid, bytes32 reasonCode) {
        if (dualFactor.teeAttestation.length == 0 || teeVerifier == address(0)) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        if (zkVerifier == address(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        }
        if (
            requestWorkloadId != bytes32(0) && dualFactor.workloadId != bytes32(0)
                && requestWorkloadId != dualFactor.workloadId
        ) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }
        bytes32 effectiveWorkloadId = dualFactor.workloadId != bytes32(0) ? dualFactor.workloadId : requestWorkloadId;
        if (effectiveWorkloadId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }

        uint256 expectedMsgField = uint256(messageHash) % BN254_SCALAR_FIELD;
        uint256 expectedWorkloadField = uint256(effectiveWorkloadId) % BN254_SCALAR_FIELD;
        if (dualFactor.publicInputs[0] != expectedMsgField) {
            return (false, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        }
        if (dualFactor.publicInputs[1] != expectedWorkloadField) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }

        bool zkOk = IDualFactorGroth16Verifier(zkVerifier)
            .verifyProof(dualFactor.a, dualFactor.b, dualFactor.c, dualFactor.publicInputs);
        if (!zkOk) {
            return (false, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        }

        bytes32 proofDigest = keccak256(abi.encode(dualFactor.a, dualFactor.b, dualFactor.c, dualFactor.publicInputs));
        (bool teeOk, bytes32 teeReason) = ITeeAttestationVerifier(teeVerifier)
            .verifyTeeAttestation(
                proofSchemeId, messageHash, proofDigest, effectiveWorkloadId, dualFactor.teeAttestation
            );
        if (!teeOk) {
            return (false, teeReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION : teeReason);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _verifyPolicyEpoch(uint64 expectedPolicyEpoch) internal view returns (bool ok, bytes32 reasonCode) {
        try safetyPlane.currentPolicyEpoch() returns (ISafetyPlane.AtomicPolicyEpoch memory activeEpoch) {
            if (expectedPolicyEpoch != activeEpoch.epochId) {
                return (false, ReasonCodes.REJECTED_STALE_POLICY_EPOCH);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_STALE_POLICY_EPOCH);
        }
    }

    function _evaluateSafetyPlane(ActionRequestV2 memory req, bytes32 signerKey, bool isV2)
        internal
        returns (bool allowed, bytes32 reasonCode)
    {
        if (!isV2) {
            return safetyPlane.evaluateAction(req.proposalHash, req.modelId, signerKey);
        }
        bytes32 effectiveScope = req.actionScope != bytes32(0) ? req.actionScope : defaultActionScope;
        if (effectiveScope == bytes32(0) && (req.capabilityFlags & CAP_HTN_STEP) == 0) {
            return safetyPlane.evaluateAction(req.proposalHash, req.modelId, signerKey);
        }
        try ISafetyPlaneV2(address(safetyPlane))
            .evaluateAction(req.proposalHash, req.modelId, signerKey, effectiveScope) returns (
            bool ok, bytes32 reason
        ) {
            return (ok, reason);
        } catch {
            if (effectiveScope != bytes32(0)) {
                return (false, ReasonCodes.REJECTED_POLICY_SCOPE_MISMATCH);
            }
            return safetyPlane.evaluateAction(req.proposalHash, req.modelId, signerKey);
        }
    }

    function _resolveMaxGas(bytes32 modelId) internal view returns (bool ok, uint256 maxGas) {
        try ISafetyPlaneV2(address(safetyPlane)).effectiveMaxGas(modelId) returns (uint256 resolvedMaxGas) {
            if (resolvedMaxGas == 0) {
                return (false, 0);
            }
            return (true, resolvedMaxGas);
        } catch {
            return (false, 0);
        }
    }

    function _invokeChatModel(address modelAddr, bytes memory prompt, uint256 maxGas)
        internal
        view
        returns (bool ok, IChatModel.Answer memory answer, uint256 gasUsed)
    {
        if (maxGas == 0) {
            return (false, answer, 0);
        }
        uint256 gasBefore = gasleft();
        try IChatModel(modelAddr).chat{gas: maxGas}(prompt) returns (IChatModel.Answer memory ans) {
            return (true, ans, gasBefore - gasleft());
        } catch {
            return (false, answer, gasBefore - gasleft());
        }
    }

    function _verifyHtnStep(bytes32 planId, uint256 stepIndex, bytes32 parentReceiptHash)
        internal
        view
        returns (bool allowed, bytes32 reasonCode)
    {
        if (address(htnStepVerifier) == address(0)) {
            return (false, ReasonCodes.REJECTED_HTN_VERIFIER_UNSET);
        }
        try htnStepVerifier.verifyStep(planId, stepIndex, parentReceiptHash) returns (bool ok, bytes32 reason) {
            if (!ok) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
        }
    }

    /// @dev Avalia o contexto OOD de um passo multi-passo em modo estritamente fail-closed antes de `chat()`.
    function _verifyOodHorizon(ActionRequestV2 memory req) internal view returns (bool allowed, bytes32 reasonCode) {
        address verifierAddr = address(htnStepVerifier);
        if (verifierAddr == address(0) || verifierAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_HTN_VERIFIER_UNSET);
        }
        bytes32 effectiveScope = req.actionScope != bytes32(0) ? req.actionScope : defaultActionScope;
        IHTNStepVerifier.OodStepContext memory ctx = IHTNStepVerifier.OodStepContext({
            planId: req.planId,
            stepIndex: req.stepIndex,
            parentReceiptHash: req.parentReceiptHash,
            proposalHash: req.proposalHash,
            modelId: req.modelId,
            actionScope: effectiveScope,
            capabilityFlags: req.capabilityFlags
        });
        try IHTNOodStepVerifier(verifierAddr).verifyOodStep(ctx) returns (bool inDistribution, bytes32 reason) {
            if (!inDistribution) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        }
    }

    /// @dev Avalia o estado composicional acumulado (`cumulativeRiskBps`, `trajectoryMask`) antes de `chat()`,
    ///      retornando `(false, reasonCode)` em violações composicionais para que `ActionGate` persista
    ///      `planHalted[planId] = true` via `_haltPlanHorizon` e emita `_shortCircuitGFail` sem rollback.
    function _verifyCompositionalTrajectory(ActionRequestV2 memory req)
        internal
        view
        returns (bool allowed, bytes32 reasonCode)
    {
        address verifierAddr = address(htnStepVerifier);
        if (verifierAddr == address(0) || verifierAddr.code.length == 0) {
            return (true, ReasonCodes.APPROVED);
        }
        bytes32 effectiveScope = req.actionScope != bytes32(0) ? req.actionScope : defaultActionScope;
        IHTNStepVerifier.CompositionalStepContext memory ctx = IHTNStepVerifier.CompositionalStepContext({
            planId: req.planId,
            stepIndex: req.stepIndex,
            parentReceiptHash: req.parentReceiptHash,
            proposalHash: req.proposalHash,
            modelId: req.modelId,
            actionScope: effectiveScope,
            skillId: req.skillId,
            capabilityFlags: req.capabilityFlags,
            cumulativeRiskBps: 0,
            trajectoryMask: 0
        });
        try IHTNCompositionalStepVerifier(verifierAddr).verifyCompositionalStep(ctx) returns (
            bool compOk, uint256, uint256, bytes32 reason
        ) {
            if (!compOk) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_COMPOSITIONAL_RISK : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch (bytes memory revertData) {
            if (revertData.length >= 164 && bytes4(revertData) == IHTNStepVerifier.PlanHorizonHalted.selector) {
                bytes32 revertReason;
                assembly ("memory-safe") {
                    revertReason := mload(add(revertData, 164))
                }
                return (false, revertReason == bytes32(0) ? ReasonCodes.REJECTED_COMPOSITIONAL_RISK : revertReason);
            }
            if (revertData.length >= 4 && bytes4(revertData) == IHTNStepVerifier.PlanHorizonHalted.selector) {
                return (false, ReasonCodes.REJECTED_COMPOSITIONAL_RISK);
            }
            // Retrocompatibilidade para implementações legadas de IHTNStepVerifier sem extensão composicional.
            if (revertData.length == 0) {
                return (true, ReasonCodes.APPROVED);
            }
            return (false, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        }
    }

    /// @dev Atualiza o acumulador composicional on-chain após execução e ancoragem do recibo.
    function _recordCompositionalTrajectory(ActionRequestV2 memory req, bytes32 receiptHash) private {
        address verifierAddr = address(htnStepVerifier);
        if (verifierAddr == address(0) || verifierAddr.code.length == 0) {
            return;
        }
        bytes32 effectiveScope = req.actionScope != bytes32(0) ? req.actionScope : defaultActionScope;
        try IHTNCompositionalStepVerifier(verifierAddr)
            .recordCompositionalStep(
                req.planId, req.stepIndex, receiptHash, effectiveScope, req.skillId, req.capabilityFlags
            ) {}
        catch (bytes memory revertData) {
            if (revertData.length >= 4 && bytes4(revertData) == IHTNStepVerifier.PlanHorizonHalted.selector) {
                assembly ("memory-safe") {
                    revert(add(revertData, 32), mload(revertData))
                }
            }
        }
    }

    /// @dev Interrompe permanentemente o horizonte do `planId` em modo fail-closed após violação OOD.
    function _haltPlanHorizon(
        bytes32 planId,
        uint256 stepIndex,
        bytes32 reasonCode,
        bytes32 proposalHash,
        bytes32 modelId
    ) private {
        if (!planHalted[planId]) {
            planHalted[planId] = true;
            planHaltReason[planId] = reasonCode;
            planHaltedAtStep[planId] = stepIndex;
            emit PlanHorizonHalted(planId, stepIndex, reasonCode, proposalHash, modelId);
        }
        address verifierAddr = address(htnStepVerifier);
        if (verifierAddr != address(0) && verifierAddr.code.length > 0) {
            try IHTNOodStepVerifier(verifierAddr).haltPlan(planId, stepIndex, reasonCode, proposalHash) {} catch {}
        }
    }

    function _verifyIdentityG0(
        bool hasIdentity,
        IOpenACVerifier.IdentityProof memory identityProof,
        bytes32 expectedActionHash
    ) internal view returns (bool ok, bytes32 reasonCode) {
        if (!hasIdentity) {
            return (false, ReasonCodes.REJECTED_MISSING_IDENTITY_PROOF);
        }
        address verifierAddr = address(openACVerifier);
        if (verifierAddr == address(0)) {
            return (false, ReasonCodes.REJECTED_MISSING_IDENTITY_PROOF);
        }
        if (verifierAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        try openACVerifier.verifyIdentity(identityProof, policyId, expectedActionHash) returns (
            bool valid, bytes32 reason
        ) {
            if (!valid) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
    }

    function _consumeIdentityG0(IOpenACVerifier.IdentityProof memory identityProof, bytes32 expectedActionHash)
        internal
        returns (bool ok, bytes32 reasonCode)
    {
        address verifierAddr = address(openACVerifier);
        if (verifierAddr == address(0)) {
            return (false, ReasonCodes.REJECTED_MISSING_IDENTITY_PROOF);
        }
        if (verifierAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        try openACVerifier.verifyAndConsumeIdentity(identityProof, policyId, expectedActionHash) returns (
            bool valid, bytes32 reason
        ) {
            if (!valid) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
    }

    function _verifySeamS7(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        internal
        view
        returns (bool ok, bytes32 reasonCode, bytes32 seamDigest)
    {
        address verifierAddr = address(seamS7);
        if (verifierAddr == address(0) || verifierAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_SEAM_S7_MISSING, bytes32(0));
        }
        try seamS7.verifySeamS7(proposalHash, modelId, messageHash, signerKey) returns (
            bool approved, bytes32 reason, bytes32 digest
        ) {
            if (!approved) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_SEAM_S7_FAILED : reason, bytes32(0));
            }
            return (true, ReasonCodes.APPROVED, digest);
        } catch {
            return (false, ReasonCodes.REJECTED_SEAM_S7_FAILED, bytes32(0));
        }
    }

    function _computeAndEmitReceipt(ActionRequestV2 memory req, bool isV2, _ExecutionDigests memory digests)
        private
        returns (bytes32 receiptHash)
    {
        if (isV2) {
            receiptHash = _computeReceiptHashV2(
                req,
                digests.chatSeed,
                digests.replyHash,
                digests.proofDigest,
                digests.s6ConstitutionalRoot,
                digests.s6QuorumDigest
            );
            // forge-lint: disable-next-line(reentrancy-events)
            emit ActionReceiptV2Anchored(
                receiptHash,
                req.proposalHash,
                req.modelId,
                req.nonce,
                digests.chatSeed,
                digests.chatGasUsed,
                digests.replyHash,
                gateVersion,
                policyId,
                req.signatureScheme,
                req.capabilityFlags,
                req.actionType,
                req.dappName,
                req.skillId,
                req.skillHash,
                req.proofSchemeId,
                digests.proofDigest,
                req.planId,
                req.stepIndex,
                req.parentReceiptHash,
                digests.s6ConstitutionalRoot,
                digests.s6QuorumDigest
            );
        } else {
            receiptHash = keccak256(
                abi.encode(
                    req.proposalHash,
                    req.modelId,
                    req.nonce,
                    digests.chatSeed,
                    digests.replyHash,
                    gateVersion,
                    policyId,
                    req.signatureScheme
                )
            );
        }

        // O evento ReceiptAnchored depende de chatSeed e replyHash, e lastNonce já foi atualizado antes da chamada externa.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash,
            req.proposalHash,
            req.modelId,
            digests.chatSeed,
            digests.chatGasUsed,
            digests.replyHash,
            gateVersion,
            policyId,
            req.signatureScheme
        );
    }

    function _shortCircuitGFail(bytes32 causeCode, bytes32 proposalHash) private returns (GateResult memory) {
        lastTerminalState = ReasonCodes.G_FAIL;
        lastFailureCause = causeCode;
        proposalTerminalState[proposalHash] = ReasonCodes.G_FAIL;
        proposalFailureCause[proposalHash] = causeCode;
        return _rejected(causeCode);
    }

    function _rejected(bytes32 reasonCode) private pure returns (GateResult memory) {
        return GateResult({
            approved: false,
            reasonCode: reasonCode,
            receiptHash: bytes32(0),
            chatSeed: bytes32(0),
            replyHash: bytes32(0),
            reply: ""
        });
    }
}
