// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {AegisPolicyRegistry} from "./AegisPolicyRegistry.sol";
import {IChatModel} from "./IChatModel.sol";
import {IDualFactorGroth16Verifier, IDualFactorTeeVerifier} from "./IDualFactorVerifiers.sol";
import {IERC1271} from "./IERC1271.sol";
import {IP256StylusVerifier} from "./IP256StylusVerifier.sol";
import {IProofSchemeVerifier, ITeeAttestationVerifier} from "./IProofSchemeVerifier.sol";
import {ISafetyPlane} from "./ISafetyPlane.sol";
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
contract ActionGate {
    error ZeroAddress();
    error Unauthorized();
    error InvalidScheme();
    error ReceiptAnchorAlreadySet();
    error InvalidTrustConfig();
    error InvalidTrustAttestation();

    enum ActionType {
        CHAT,
        TOOL_CALL
    }

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
    }

    struct HighValueActionRequest {
        bytes32 proposalHash;
        bytes32 modelId;
        uint256 nonce;
        bytes prompt;
        bytes signature;
        bytes pubkey;
        bytes32 signatureScheme;
        bytes32 proofSchemeId;
        bytes proofEnvelope;
        bytes32[] proofPublicInputs;
        bytes teeAttestation;
    }

    struct DualFactorProof {
        uint256[2] a;
        uint256[2][2] b;
        uint256[2] c;
        uint256[2] publicInputs;
        bytes teeAttestation;
    }

    struct TrustAttestation {
        uint256 trustScore;
        uint64 lastVerifiedAt;
        bool attested;
    }

    struct PreflightRequest {
        bytes32 proposalHash;
        bytes32 modelId;
        uint256 nonce;
        bytes32 messageHash;
        bytes32 signatureScheme;
        bool hasDualFactor;
        bool unknownCapabilities;
        bool checkAegisSkill;
        bool checkTypedSkillPin;
        ActionType actionType;
        bool dappNameEmpty;
        bytes32 skillId;
        bytes32 typedSkillId;
        bytes32 skillHash;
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
        bytes proofEnvelope;
        bytes32[] proofPublicInputs;
        bytes teeAttestation;
        DualFactorProof dualFactor;
    }

    event ReceiptAnchorBound(address indexed receiptAnchor);
    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event ProofSchemeRouterUpdated(address indexed previousRouter, address indexed newRouter);
    event TeeAttestationVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event DualFactorVerifiersUpdated(address indexed zkVerifier, address indexed teeVerifier);
    event HighValueActionVerified(
        bytes32 indexed receiptHash, bytes32 indexed modelId, bytes32 indexed proofSchemeId, bytes32 proofDigest
    );
    event PolicyRegistryUpdated(address indexed previousRegistry, address indexed newRegistry);

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    event SkillReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 skillId,
        bytes32 skillHash,
        bytes32 chatSeed,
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
        bytes32 proofDigest
    );

    event VerifierRegistered(bytes32 indexed signatureScheme, address indexed verifier);
    event P256StylusVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event Rip7212EnabledUpdated(bool enabled);
    event TrustDecayConfigUpdated(uint256 lambdaWad, uint256 minEffectiveTrust, bool enabled);
    event AgentTrustAttested(bytes32 indexed signerKey, uint256 trustScore, uint64 lastVerifiedAt);
    event TrustAttestorUpdated(address indexed previousAttestor, address indexed newAttestor);

    uint256 public constant CAP_SKILL_PIN = 1 << 0;
    uint256 public constant CAP_TYPED_ACTION = 1 << 1;
    uint256 public constant CAP_PROOF_ENVELOPE = 1 << 2;
    uint256 public constant CAP_DUAL_FACTOR_BN254_TEE = 1 << 3;
    uint256 internal constant CAP_KNOWN_MASK =
        CAP_SKILL_PIN | CAP_TYPED_ACTION | CAP_PROOF_ENVELOPE | CAP_DUAL_FACTOR_BN254_TEE;

    uint256 public constant TRUST_DECAY_SCALE = 1e18;
    uint256 internal constant LN2_WAD = 693_147_180_559_945_309;
    uint256 internal constant MAX_DECAY_X = 42 * 1e18;

    bytes4 internal constant EIP1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 internal constant EIP1271_GAS_CAP = 100_000;
    uint256 internal constant P256_STYLUS_GAS_CAP = 250_000;
    address internal constant RIP7212_PRECOMPILE = address(0x0100);
    uint256 internal constant BN254_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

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
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    /// @notice Transfere o endereço de governança autorizado a vincular `PinnedSkillRegistry`.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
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
        if (verifier == address(0)) revert ZeroAddress();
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
    function setReceiptAnchor(WormGraphReceiptAnchor receiptAnchor_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (address(receiptAnchor_) == address(0)) revert ZeroAddress();
        if (address(receiptAnchor) != address(0)) revert ReceiptAnchorAlreadySet();

        receiptAnchor = receiptAnchor_;
        emit ReceiptAnchorBound(address(receiptAnchor_));
    }

    /// @notice Configura os verificadores de duplo fator (Groth16 BN254 + TEE WAVS/SGX).
    function setDualFactorVerifiers(address zkVerifier_, address teeVerifier_) external onlyDeployer {
        if (zkVerifier_ == address(0) || teeVerifier_ == address(0)) revert ZeroAddress();
        zkVerifier = zkVerifier_;
        teeVerifier = teeVerifier_;
        emit DualFactorVerifiersUpdated(zkVerifier_, teeVerifier_);
    }

    /// @notice Configura o roteador plugável `IProofSchemeVerifier` para ações de alto valor.
    function setProofSchemeRouter(IProofSchemeVerifier router_) external onlyDeployer {
        if (address(router_) == address(0)) revert ZeroAddress();
        address previous = address(proofSchemeRouter);
        proofSchemeRouter = router_;
        emit ProofSchemeRouterUpdated(previous, address(router_));
    }

    /// @notice Configura o verificador de co-atestação TEE WAVS/SGX (`ITeeAttestationVerifier`).
    function setTeeAttestationVerifier(ITeeAttestationVerifier teeVerifier_) external onlyDeployer {
        if (address(teeVerifier_) == address(0)) revert ZeroAddress();
        address previous = address(teeAttestationVerifier);
        teeAttestationVerifier = teeVerifier_;
        emit TeeAttestationVerifierUpdated(previous, address(teeVerifier_));
    }

    /// @notice Configura explicitamente o contrato `AegisPolicyRegistry` para verificação fail-closed de skills.
    function setPolicyRegistry(AegisPolicyRegistry policyRegistry_) external onlyDeployer {
        if (address(policyRegistry_) == address(0)) revert ZeroAddress();
        address previous = address(policyRegistry);
        policyRegistry = policyRegistry_;
        emit PolicyRegistryUpdated(previous, address(policyRegistry_));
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

    /// @notice Registra metadados atestados de confiança (`trustScore`, `lastVerifiedAt`) para um signatário.
    function setAgentTrustAttestation(bytes32 signerKey, uint256 trustScore, uint64 lastVerifiedAt)
        external
        onlyDeployer
    {
        if (signerKey == bytes32(0) || lastVerifiedAt == 0 || lastVerifiedAt > block.timestamp) {
            revert InvalidTrustAttestation();
        }
        agentTrust[signerKey] =
            TrustAttestation({trustScore: trustScore, lastVerifiedAt: lastVerifiedAt, attested: true});
        emit AgentTrustAttested(signerKey, trustScore, lastVerifiedAt);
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
        uint256 elapsedDays = (block.timestamp - att.lastVerifiedAt) / 1 days;
        return computeEffectiveTrust(att.trustScore, trustDecayLambdaWad, elapsedDays);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura Stage 0.
    function computeMessageHash(bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes calldata prompt)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                block.chainid, address(this), gateVersion, policyId, proposalHash, modelId, nonce, keccak256(prompt)
            )
        );
    }

    /// @notice Calcula o digest canônico separado por domínio vinculando `skillId` e `skillHash` à assinatura da ação.
    function computeMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes32 skillId,
        bytes32 skillHash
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
                skillId,
                skillHash
            )
        );
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `ActionRequestV2`.
    function computeRequestV2MessageHash(ActionRequestV2 memory req) public view returns (bytes32) {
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
                req.proofSchemeId
            )
        );
    }

    function _computeReceiptHashV2(ActionRequestV2 memory req, bytes32 chatSeed, bytes32 replyHash, bytes32 proofDigest)
        internal
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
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
            )
        );
    }

    /// @notice Executa uma ação Stage 0 (7 argumentos) delegando integralmente para `_preflightAndExecute`.
    /// @dev Qualquer rejeição (REJECTED_*) retorna imediatamente sem mutar `lastNonce` ou invocar `IChatModel.chat()`.
    ///      A supervisão de vivacidade Juno `x/clock` v2 é imposta exclusivamente em `SafetyPlane.sol`.
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        PreflightRequest memory preflight;
        preflight.proposalHash = proposalHash;
        preflight.modelId = modelId;
        preflight.nonce = nonce;
        preflight.messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt);
        preflight.signatureScheme = signatureScheme;

        (bool ok, bytes32 reasonCode, bytes32 signerKey, address modelAddr) =
            _preflightAndResolve(preflight, signature, pubkey);
        if (!ok) {
            return _rejected(reasonCode);
        }

        return _executeAndAnchor(signerKey, modelAddr, proposalHash, modelId, nonce, prompt, signatureScheme, "");
    }

    /// @notice Executa uma ação condicionada ao pipeline M1 e à verificação fail-closed de `(skillId, skillHash)` no `AegisPolicyRegistry`.
    /// @dev Valida o skill exclusivamente no `AegisPolicyRegistry` antes de atualizar `lastNonce` ou invocar `IChatModel.chat(prompt)`.
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes32 skillId,
        bytes32 skillHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        PreflightRequest memory preflight;
        preflight.proposalHash = proposalHash;
        preflight.modelId = modelId;
        preflight.nonce = nonce;
        preflight.messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt, skillId, skillHash);
        preflight.signatureScheme = signatureScheme;
        preflight.checkAegisSkill = true;
        preflight.skillId = skillId;
        preflight.skillHash = skillHash;

        (bool ok, bytes32 reasonCode, bytes32 signerKey, address modelAddr) =
            _preflightAndResolve(preflight, signature, pubkey);
        if (!ok) {
            return _rejected(reasonCode);
        }

        result = _executeAndAnchor(
            signerKey, modelAddr, proposalHash, modelId, nonce, prompt, signatureScheme, abi.encode(skillId, skillHash)
        );

        // forge-lint: disable-next-line(reentrancy-events)
        emit SkillReceiptAnchored(
            result.receiptHash,
            proposalHash,
            modelId,
            skillId,
            skillHash,
            result.chatSeed,
            result.replyHash,
            gateVersion,
            policyId,
            signatureScheme
        );

        return result;
    }

    /// @notice Executa uma ação versionada V2 (`ActionRequestV2`) pelo pipeline unificado `_preflightAndResolve`.
    function executeRequestV2(ActionRequestV2 calldata req) external returns (GateResult memory result) {
        bytes32 messageHash = computeRequestV2MessageHash(req);
        bool hasProofEnvelope = (req.capabilityFlags & CAP_PROOF_ENVELOPE) != 0;
        bool hasDualFactor = (req.capabilityFlags & CAP_DUAL_FACTOR_BN254_TEE) != 0;

        PreflightRequest memory preflight;
        preflight.proposalHash = req.proposalHash;
        preflight.modelId = req.modelId;
        preflight.nonce = req.nonce;
        preflight.messageHash = messageHash;
        preflight.signatureScheme = req.signatureScheme;
        preflight.hasDualFactor = hasProofEnvelope || hasDualFactor;
        preflight.unknownCapabilities = (req.capabilityFlags & ~CAP_KNOWN_MASK) != 0;
        preflight.checkAegisSkill = (req.capabilityFlags & CAP_SKILL_PIN) != 0;
        preflight.checkTypedSkillPin = (req.capabilityFlags & CAP_TYPED_ACTION) != 0;
        preflight.actionType = req.actionType;
        preflight.dappNameEmpty = bytes(req.dappName).length == 0;
        preflight.skillId = req.skillId;
        preflight.typedSkillId = keccak256(bytes(req.dappName));
        preflight.skillHash = req.skillHash;

        (bool ok, bytes32 reasonCode, bytes32 signerKey, address modelAddr) =
            _preflightAndResolve(preflight, req.signature, req.pubkey);
        if (!ok) {
            return _rejected(reasonCode);
        }

        bytes32 proofDigest = bytes32(0);
        if (hasProofEnvelope) {
            (bool envelopeOk, bytes32 envelopeReason, bytes32 computedDigest) =
                _verifyProofEnvelopeCapability(req, messageHash);
            if (!envelopeOk) {
                return _rejected(envelopeReason);
            }
            proofDigest = computedDigest;
        }

        if (hasDualFactor) {
            if (req.proofSchemeId != bytes32(0)) {
                bytes32 boundScheme = modelRegistry.proofSchemeOf(req.modelId);
                if (boundScheme != bytes32(0) && boundScheme != req.proofSchemeId) {
                    return _rejected(ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
                }
            }
            (bool dfOk, bytes32 dfReason) = _verifyDualFactor(messageHash, req.modelId, req.dualFactor);
            if (!dfOk) {
                return _rejected(dfReason);
            }
            if (!hasProofEnvelope) {
                proofDigest = keccak256(abi.encode(req.dualFactor));
            }
        }

        lastNonce[signerKey] = req.nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(req.prompt);

        bytes32 replyHash = keccak256(answer.reply);
        bytes32 receiptHash = _computeReceiptHashV2(req, answer.seed, replyHash, proofDigest);

        // forge-lint: disable-next-line(reentrancy-events)
        emit ActionReceiptV2Anchored(
            receiptHash,
            req.proposalHash,
            req.modelId,
            req.nonce,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            req.signatureScheme,
            req.capabilityFlags,
            req.actionType,
            req.dappName,
            req.skillId,
            req.skillHash,
            req.proofSchemeId,
            proofDigest
        );

        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash,
            req.proposalHash,
            req.modelId,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            req.signatureScheme
        );

        if (hasProofEnvelope || hasDualFactor) {
            // forge-lint: disable-next-line(reentrancy-events)
            emit HighValueActionVerified(receiptHash, req.modelId, req.proofSchemeId, proofDigest);
        }

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, req.modelId, answer.seed);
            assert(anchoredSeq > 0 && newMmrRoot != bytes32(0) && (anchoredSeq == 1 || parentHash != bytes32(0)));
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply
        });
    }

    /// @notice Executa uma ação de alto valor exigindo simultaneamente prova ZK/PQ válida via
    ///         `IProofSchemeVerifier` e co-atestação TEE WAVS/SGX via `ITeeAttestationVerifier`.
    /// @dev Falha fechado se o esquema estiver depreciado, revogado, expirado (`block.timestamp >= sunsetTimestamp`),
    ///      desconhecido, ou se faltar/falhar a prova ZK ou a co-atestação TEE.
    function executeHighValueAction(HighValueActionRequest calldata req) external returns (GateResult memory result) {
        bytes32 messageHash = computeMessageHash(req.proposalHash, req.modelId, req.nonce, req.prompt);
        PreflightRequest memory preflight;
        preflight.proposalHash = req.proposalHash;
        preflight.modelId = req.modelId;
        preflight.nonce = req.nonce;
        preflight.messageHash = messageHash;
        preflight.signatureScheme = req.signatureScheme;
        preflight.hasDualFactor = true;

        (bool ok, bytes32 reasonCode, bytes32 signerKey, address modelAddr) =
            _preflightAndResolve(preflight, req.signature, req.pubkey);
        if (!ok) {
            return _rejected(reasonCode);
        }

        {
            bytes32 boundScheme = modelRegistry.modelProofScheme(req.modelId);
            if (boundScheme != bytes32(0) && boundScheme != req.proofSchemeId) {
                return _rejected(ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
            }
            (bool schemeActive, bytes32 schemeReason,) = modelRegistry.evaluateProofScheme(req.proofSchemeId);
            if (!schemeActive) {
                return _rejected(schemeReason);
            }
        }

        if (address(proofSchemeRouter) == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (req.teeAttestation.length == 0) {
            return _rejected(ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        if (address(teeAttestationVerifier) == address(0)) {
            return _rejected(ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        {
            (bool proofOk, bytes32 proofReason) =
                proofSchemeRouter.verifyProofEnvelope(req.proofSchemeId, req.proofEnvelope, req.proofPublicInputs);
            if (!proofOk) {
                return _rejected(proofReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : proofReason);
            }
        }

        bytes32 proofDigest = keccak256(req.proofEnvelope);
        {
            (bool teeOk, bytes32 teeReason) = teeAttestationVerifier.verifyTeeAttestation(
                req.proofSchemeId, messageHash, proofDigest, req.teeAttestation
            );
            if (!teeOk) {
                return _rejected(teeReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION : teeReason);
            }
        }

        result = _executeAndAnchor(
            signerKey,
            modelAddr,
            req.proposalHash,
            req.modelId,
            req.nonce,
            req.prompt,
            req.signatureScheme,
            abi.encode(req.proofSchemeId, proofDigest)
        );

        // forge-lint: disable-next-line(reentrancy-events)
        emit HighValueActionVerified(result.receiptHash, req.modelId, req.proofSchemeId, proofDigest);

        return result;
    }

    /// @notice Executa uma ação de alto valor com prova duplo fator BN254 Groth16 + TEE WAVS/SGX.
    function executeHighValueAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme,
        DualFactorProof calldata dualFactor
    ) external returns (GateResult memory result) {
        bytes32 messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt);
        PreflightRequest memory preflight;
        preflight.proposalHash = proposalHash;
        preflight.modelId = modelId;
        preflight.nonce = nonce;
        preflight.messageHash = messageHash;
        preflight.signatureScheme = signatureScheme;
        preflight.hasDualFactor = true;

        (bool ok, bytes32 reasonCode, bytes32 signerKey, address modelAddr) =
            _preflightAndResolve(preflight, signature, pubkey);
        if (!ok) {
            return _rejected(reasonCode);
        }

        {
            (bool dfOk, bytes32 dfReason) = _verifyDualFactor(messageHash, modelId, dualFactor);
            if (!dfOk) {
                return _rejected(dfReason);
            }
        }

        return _executeAndAnchor(signerKey, modelAddr, proposalHash, modelId, nonce, prompt, signatureScheme, "");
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
        (bool proofOk, bytes32 proofReason) =
            proofSchemeRouter.verifyProofEnvelope(req.proofSchemeId, req.proofEnvelope, req.proofPublicInputs);
        if (!proofOk) {
            return (false, proofReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : proofReason, bytes32(0));
        }
        proofDigest = keccak256(req.proofEnvelope);
        (bool teeOk, bytes32 teeReason) =
            teeAttestationVerifier.verifyTeeAttestation(req.proofSchemeId, messageHash, proofDigest, req.teeAttestation);
        if (!teeOk) {
            return
                (false, teeReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION : teeReason, bytes32(0));
        }
        return (true, ReasonCodes.APPROVED, proofDigest);
    }

    /// @dev Pipeline interno único de preflight e resolução de modelo imposto a todos os 5 entrypoints `execute*`.
    ///      Ordem estrita: `safetyPlane.evaluateAction` -> `_verifySignature` -> confiança atestada (`_verifyAttestedTrust`)
    ///      -> `nonce` monotônico -> verificação opcional de skill -> `modelRegistry.resolve` -> `_checkModelProofScheme`.
    function _preflightAndResolve(PreflightRequest memory req, bytes calldata signature, bytes calldata pubkey)
        internal
        returns (bool ok, bytes32 reasonCode, bytes32 signerKey, address modelAddr)
    {
        signerKey = keccak256(abi.encodePacked(req.signatureScheme, pubkey));

        // 1. Verificação única do plano de segurança (M1: inclui heartbeat TTL Juno x/clock v2)
        {
            (bool allowed, bytes32 safetyReason) = safetyPlane.evaluateAction(req.proposalHash, req.modelId, signerKey);
            if (!allowed) {
                return (false, safetyReason, signerKey, address(0));
            }
        }

        // 2. Verificação de assinatura via tabela leve de despacho
        {
            (bool validSig, bytes32 verifyReason) =
                _verifySignature(req.messageHash, signature, pubkey, req.signatureScheme);
            if (!validSig) {
                return (false, verifyReason, signerKey, address(0));
            }
        }

        // 3. Endurecimento fail-closed por decaimento monotônico de confiança atestada
        {
            (bool trustOk, bytes32 trustReason) = _verifyAttestedTrust(signerKey);
            if (!trustOk) {
                return (false, trustReason, signerKey, address(0));
            }
        }

        // 4. Verificação monotônica de nonce por signatário + esquema
        if (req.nonce <= lastNonce[signerKey]) {
            return (false, ReasonCodes.REJECTED_REPLAY_NONCE, signerKey, address(0));
        }

        // 5. Verificação opcional fail-closed de capacidades e skill no AegisPolicyRegistry
        if (req.unknownCapabilities) {
            return (false, ReasonCodes.REJECTED_POLICY_VIOLATION, signerKey, address(0));
        }
        if (req.checkAegisSkill) {
            (bool skillAllowed, bytes32 skillReason) = _verifyAegisSkill(req.skillId, req.skillHash);
            if (!skillAllowed) {
                return (false, skillReason, signerKey, address(0));
            }
        }
        if (req.checkTypedSkillPin && req.actionType == ActionType.TOOL_CALL) {
            if (req.dappNameEmpty) {
                return (false, ReasonCodes.REJECTED_UNPINNED_SKILL, signerKey, address(0));
            }
            (bool skillAllowed, bytes32 skillReason) = _verifyAegisSkill(req.typedSkillId, req.skillHash);
            if (!skillAllowed) {
                return (false, skillReason, signerKey, address(0));
            }
        }

        // 6. Resolução do modelo via ModelRegistry
        modelAddr = modelRegistry.resolve(req.modelId);
        if (modelAddr == address(0)) {
            return (false, ReasonCodes.REJECTED_UNKNOWN_MODEL, signerKey, address(0));
        }

        // 7. Verificação de ciclo de vida e duplo fator do esquema de prova do modelo
        {
            (bool schemeOk, bytes32 schemeReason) = _checkModelProofScheme(req.modelId, req.hasDualFactor);
            if (!schemeOk) {
                return (false, schemeReason, signerKey, address(0));
            }
        }

        return (true, ReasonCodes.APPROVED, signerKey, modelAddr);
    }

    /// @dev Atualiza `lastNonce[signerKey]`, invoca `IChatModel.chat(prompt)`, ancora o recibo e emite `ReceiptAnchored`.
    function _executeAndAnchor(
        bytes32 signerKey,
        address modelAddr,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes32 signatureScheme,
        bytes memory extraReceiptTail
    ) internal returns (GateResult memory result) {
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        bytes32 replyHash = keccak256(answer.reply);
        bytes memory baseEncoded =
            abi.encode(proposalHash, modelId, nonce, answer.seed, replyHash, gateVersion, policyId, signatureScheme);
        bytes32 receiptHash = extraReceiptTail.length == 0
            ? keccak256(baseEncoded)
            : keccak256(bytes.concat(baseEncoded, extraReceiptTail));

        // O evento ReceiptAnchored depende de answer.seed e answer.reply retornados por IChatModel.chat (view),
        // e lastNonce já foi atualizado antes da chamada externa.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash, proposalHash, modelId, answer.seed, replyHash, gateVersion, policyId, signatureScheme
        );

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, modelId, answer.seed);
            assert(anchoredSeq > 0 && newMmrRoot != bytes32(0) && (anchoredSeq == 1 || parentHash != bytes32(0)));
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply
        });
    }

    function _verifyAttestedTrust(bytes32 signerKey) internal view returns (bool ok, bytes32 reasonCode) {
        if (!trustEnforcementEnabled) {
            return (true, ReasonCodes.APPROVED);
        }
        TrustAttestation storage att = agentTrust[signerKey];
        if (!att.attested) {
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
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        return ISignatureVerifier(verifier).verify(messageHash, signature, pubkey, signatureScheme);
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
        bool callOk;
        uint256 returnSize;
        bytes32 returnedWord = bytes32(0);

        assembly ("memory-safe") {
            callOk := staticcall(EIP1271_GAS_CAP, wallet, add(payload, 0x20), mload(payload), 0x00, 0x20)
            returnSize := returndatasize()
            if eq(returnSize, 0x20) {
                returnedWord := mload(0x00)
            }
        }

        if (!callOk || returnSize != 32 || returnedWord != bytes32(EIP1271_MAGIC_VALUE)) {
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
        if (!rip7212Enabled && p256StylusVerifier == address(0)) {
            return signatureVerifier.verify(messageHash, signature, pubkey, ReasonCodes.SCHEME_P256_SECP256R1);
        }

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
            address precompile = RIP7212_PRECOMPILE;
            bytes memory precompileInput = abi.encode(messageHash, r, s, qx, qy);
            bool precompileOk;
            uint256 precompileRetSize;
            uint256 precompileWord = 0;

            assembly ("memory-safe") {
                precompileOk := staticcall(
                    gas(),
                    precompile,
                    add(precompileInput, 0x20),
                    mload(precompileInput),
                    0x00,
                    0x20
                )
                precompileRetSize := returndatasize()
                if eq(precompileRetSize, 0x20) {
                    precompileWord := mload(0x00)
                }
            }

            if (precompileOk && precompileRetSize == 32) {
                if (precompileWord == 1) {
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
        bool stylusOk;
        uint256 stylusRetSize;
        uint256 stylusWord = 0;

        assembly ("memory-safe") {
            stylusOk := staticcall(
                P256_STYLUS_GAS_CAP,
                stylusVerifier,
                add(stylusCalldata, 0x20),
                mload(stylusCalldata),
                0x00,
                0x20
            )
            stylusRetSize := returndatasize()
            if eq(stylusRetSize, 0x20) {
                stylusWord := mload(0x00)
            }
        }

        if (!stylusOk || stylusRetSize != 32 || stylusWord != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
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
            return (false, schemeReason);
        }
        if (!hasDualFactor && (requiresTee || modelRegistry.proofSchemeRequiresDualFactor(schemeId))) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Exige verificação simultânea de prova BN254 Groth16 e atestação TEE WAVS/SGX
    ///      vinculadas ao mesmo digest `messageHash`. Falha fechada em qualquer erro.
    function _verifyDualFactor(bytes32 messageHash, bytes32 modelId, DualFactorProof memory dualFactor)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (dualFactor.teeAttestation.length == 0 || teeVerifier == address(0)) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        if (zkVerifier == address(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        }

        uint256 expectedMsgField = uint256(messageHash) % BN254_SCALAR_FIELD;
        uint256 expectedModelField = uint256(modelId) % BN254_SCALAR_FIELD;
        if (dualFactor.publicInputs[0] != expectedMsgField || dualFactor.publicInputs[1] != expectedModelField) {
            return (false, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        }

        bool zkOk = IDualFactorGroth16Verifier(zkVerifier)
            .verifyProof(dualFactor.a, dualFactor.b, dualFactor.c, dualFactor.publicInputs);
        if (!zkOk) {
            return (false, ReasonCodes.REJECTED_INVALID_ZK_PROOF);
        }

        bool teeOk = IDualFactorTeeVerifier(teeVerifier).verifyAttestation(messageHash, dualFactor.teeAttestation);
        if (!teeOk) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        return (true, ReasonCodes.APPROVED);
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
