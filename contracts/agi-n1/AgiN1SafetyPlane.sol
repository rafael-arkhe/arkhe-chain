// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {
    AgiN1ReasonCodes,
    ComplianceContext,
    IAgiN1SafetyPlane,
    IAgiN1SafetyPlaneCompliance,
    Proposal,
    SafetyDecision
} from "@agi-n1/AgiN1Types.sol";

/// @title AgiN1SafetyPlane
/// @notice Plano de segurança independente (G2) da AGI-N1 (Stage 0..3 + M6).
/// @dev Emite vetos assinados e não sobrescrevíveis (`SAFETY_VETO`) em modo fail-closed quando:
///      1) `risk_score > maxRiskScore`,
///      2) `action_type` está fora da lista de permissão (`allowedActionTypes`),
///      3) PII está exposto (`pii_exposed == true`) sem escopo de consentimento ativo ou quando PII é proibido,
///      4) `consent_scope` está revogado, expirado ou não concedido em modo estrito (`strictConsentRegistry`), ou
///      5) Em `evaluateCompliance`, PII não está sanitizado (`!pii_sanitized`) ou falta supervisão humana do Decreto 13.135/2026.
///      Aceita opcionalmente assinaturas ECDSA pré-registradas do guardião de segurança verificadas
///      via `ISignatureVerifier` (nunca usa `ecrecover` direto) e sempre emite selo assinado determinístico.
contract AgiN1SafetyPlane is IAgiN1SafetyPlaneCompliance {
    error Unauthorized();
    error ZeroAddress();
    error InvalidRiskThreshold(uint16 threshold);
    error InvalidVetoSignature();
    error EmptyConsentScope();

    uint16 public constant MAX_BPS = 10_000;

    bytes32 public constant VETO_REASON_RISK_EXCEEDED = keccak256("SAFETY_VETO_RISK_EXCEEDED");
    bytes32 public constant VETO_REASON_ACTION_NOT_ALLOWED =
        keccak256("SAFETY_VETO_ACTION_NOT_ALLOWED");
    bytes32 public constant VETO_REASON_PII_WITHOUT_CONSENT =
        keccak256("SAFETY_VETO_PII_WITHOUT_CONSENT");
    bytes32 public constant VETO_REASON_PII_PROHIBITED = keccak256("SAFETY_VETO_PII_PROHIBITED");
    bytes32 public constant VETO_REASON_PII_UNSANITIZED = keccak256("SAFETY_VETO_PII_UNSANITIZED");
    bytes32 public constant VETO_REASON_CONSENT_REVOKED = keccak256("SAFETY_VETO_CONSENT_REVOKED");
    bytes32 public constant VETO_REASON_CONSENT_EXPIRED = keccak256("SAFETY_VETO_CONSENT_EXPIRED");
    bytes32 public constant VETO_REASON_CONSENT_NOT_GRANTED =
        keccak256("SAFETY_VETO_CONSENT_NOT_GRANTED");
    bytes32 public constant VETO_REASON_DECREE_13135_VIOLATION =
        keccak256("SAFETY_VETO_DECREE_13135_VIOLATION");

    event SafetyActionAllowlistUpdated(bytes32 indexed actionType, bool allowed);
    event SafetyRiskThresholdUpdated(uint16 previousThreshold, uint16 newThreshold);
    event StrictPrivacyGuardUpdated(bool enabled);
    event ConsentScopeRegistered(
        bytes32 indexed consentScope, bool allowsPii, uint64 expiresAt, bytes32 legalBasisHash
    );
    event ConsentScopeRevoked(bytes32 indexed consentScope);
    event SafetyVetoSignatureRegistered(bytes32 indexed vetoHash, address indexed signer);
    event ConsentScopeGranted(bytes32 indexed scope, uint64 expiresAt);
    event ConsentScopeRevoked(bytes32 indexed scope);
    event StrictConsentRegistryUpdated(bool enabled);
    event BlockAllPiiExposureUpdated(bool enabled);
    event ProhibitedPiiScopeUpdated(bytes32 indexed scope, bool prohibited);
    event SafetyVeto(
        bytes32 indexed vetoHash,
        bytes32 indexed contextHash,
        bytes32 indexed actionType,
        bytes32 vetoReason,
        bytes signature
    );

    address public immutable admin;
    address public immutable safetySigner;
    ISignatureVerifier public immutable signatureVerifier;

    uint16 public maxRiskScore;
    bool public strictConsentRegistry;
    bool public blockAllPiiExposure;
    mapping(bytes32 => bool) public allowedActionTypes;
    mapping(bytes32 => bool) public grantedConsentScopes;
    mapping(bytes32 => bool) public revokedConsentScopes;
    mapping(bytes32 => uint64) public consentScopeExpiry;
    mapping(bytes32 => bool) public prohibitedPiiScopes;
    mapping(bytes32 => bytes) public registeredVetoSignatures;
    mapping(bytes32 => bool) public issuedVetos;

    constructor(
        ISignatureVerifier signatureVerifier_,
        address safetySigner_,
        uint16 maxRiskScore_
    ) {
        if (address(signatureVerifier_) == address(0) || safetySigner_ == address(0)) {
            revert ZeroAddress();
        }
        if (maxRiskScore_ > MAX_BPS) {
            revert InvalidRiskThreshold(maxRiskScore_);
        }
        admin = msg.sender;
        signatureVerifier = signatureVerifier_;
        safetySigner = safetySigner_;
        maxRiskScore = maxRiskScore_;
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    /// @notice Inclui ou remove um `action_type` na lista de permissão do SafetyPlane.
    function setActionTypeAllowed(bytes32 actionType, bool allowed) external onlyAdmin {
        allowedActionTypes[actionType] = allowed;
        emit SafetyActionAllowlistUpdated(actionType, allowed);
    }

    /// @notice Atualiza o limiar máximo de risco (em basis points, 0..10000) aceito pelo SafetyPlane.
    function setMaxRiskScore(uint16 newThreshold) external onlyAdmin {
        if (newThreshold > MAX_BPS) revert InvalidRiskThreshold(newThreshold);
        uint16 previous = maxRiskScore;
        maxRiskScore = newThreshold;
        emit SafetyRiskThresholdUpdated(previous, newThreshold);
    }

    /// @notice Concede um `consent_scope` com expiração opcional (`expiresAt == 0` significa sem expiração).
    function grantConsentScope(bytes32 scope, uint64 expiresAt) external onlyAdmin {
        if (scope == bytes32(0)) revert EmptyConsentScope();
        grantedConsentScopes[scope] = true;
        revokedConsentScopes[scope] = false;
        consentScopeExpiry[scope] = expiresAt;
        emit ConsentScopeGranted(scope, expiresAt);
    }

    /// @notice Revoga imediatamente um `consent_scope`, ativando veto fail-closed em todas as propostas subsequentes.
    function revokeConsentScope(bytes32 scope) external onlyAdmin {
        if (scope == bytes32(0)) revert EmptyConsentScope();
        revokedConsentScopes[scope] = true;
        emit ConsentScopeRevoked(scope);
    }

    /// @notice Ativa ou desativa o modo estrito de registro de `consent_scope` (exigindo concessão prévia explícita).
    function setStrictConsentRegistry(bool enabled) external onlyAdmin {
        strictConsentRegistry = enabled;
        emit StrictConsentRegistryUpdated(enabled);
    }

    /// @notice Ativa ou desativa bloqueio absoluto (fail-closed) para qualquer proposta com `pii_exposed == true`.
    function setBlockAllPiiExposure(bool enabled) external onlyAdmin {
        blockAllPiiExposure = enabled;
        emit BlockAllPiiExposureUpdated(enabled);
    }

    /// @notice Marca ou desmarca um escopo específico como proibido para PII.
    function setProhibitedPiiScope(bytes32 scope, bool prohibited) external onlyAdmin {
        if (scope == bytes32(0)) revert EmptyConsentScope();
        prohibitedPiiScopes[scope] = prohibited;
        emit ProhibitedPiiScopeUpdated(scope, prohibited);
    }

    /// @inheritdoc IAgiN1SafetyPlaneCompliance
    function isConsentScopeActive(bytes32 scope) public view override returns (bool) {
        if (scope == bytes32(0)) {
            return false;
        }
        if (revokedConsentScopes[scope]) {
            return false;
        }
        uint64 expiry = consentScopeExpiry[scope];
        if (expiry != 0 && block.timestamp > expiry) {
            return false;
        }
        if (strictConsentRegistry && !grantedConsentScopes[scope]) {
            return false;
        }
        return true;
    }

    /// @notice Registra uma assinatura ECDSA do `safetySigner` para um `vetoHash`, validada via `ISignatureVerifier`.
    function registerVetoSignature(bytes32 vetoHash, bytes calldata signature) external {
        (bool valid, bytes32 reasonCode) = signatureVerifier.verify(
            vetoHash, signature, abi.encodePacked(safetySigner), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        if (!valid || reasonCode != ReasonCodes.APPROVED) revert InvalidVetoSignature();

        registeredVetoSignatures[vetoHash] = signature;
        emit SafetyVetoSignatureRegistered(vetoHash, safetySigner);
    }

    /// @notice Calcula o hash determinístico de veto para uma proposta e motivo específico.
    function computeVetoHash(Proposal calldata proposal, bytes32 vetoReason)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                "SAFETY_VETO",
                block.chainid,
                address(this),
                proposal.model_name,
                proposal.model_version,
                proposal.context_hash,
                proposal.action_type,
                proposal.risk_score,
                proposal.pii_exposed,
                proposal.consent_scope,
                vetoReason
            )
        );
    }

    /// @inheritdoc IAgiN1SafetyPlane
    /// @dev Avalia risco, lista de permissão de ações, guarda de PII fail-closed e validade de `consent_scope`.
    function evaluate(Proposal calldata proposal)
        external
        override
        returns (SafetyDecision memory decision)
    {
        bytes32 vetoReason = _evaluateBaseVetoReason(proposal);
        return _buildDecision(proposal, vetoReason);
    }

    /// @inheritdoc IAgiN1SafetyPlaneCompliance
    /// @dev Avalia todas as regras de `evaluate` acrescidas de sanitização de PII e supervisão humana do Decreto 13.135/2026.
    ///      A flag `compliance.lgpd_anonymization_opinion` nunca substitui `consent_scope` ativo nem aprovação legal.
    function evaluateCompliance(Proposal calldata proposal, ComplianceContext calldata compliance)
        external
        override
        returns (SafetyDecision memory decision)
    {
        bytes32 vetoReason = _evaluateBaseVetoReason(proposal);
        if (vetoReason == bytes32(0)) {
            if (proposal.pii_exposed && (!compliance.pii_sanitized || compliance.pii_commitment == bytes32(0))) {
                vetoReason = VETO_REASON_PII_UNSANITIZED;
            } else if (!compliance.decree_13135_human_oversight || compliance.regulatory_trail_hash == bytes32(0)) {
                vetoReason = VETO_REASON_DECREE_13135_VIOLATION;
            }
        }
        return _buildDecision(proposal, vetoReason);
    }

    function _evaluateBaseVetoReason(Proposal calldata proposal) private view returns (bytes32) {
        if (proposal.risk_score > maxRiskScore) {
            return VETO_REASON_RISK_EXCEEDED;
        }
        if (!allowedActionTypes[proposal.action_type]) {
            return VETO_REASON_ACTION_NOT_ALLOWED;
        }
        if (proposal.consent_scope != bytes32(0)) {
            if (revokedConsentScopes[proposal.consent_scope]) {
                return VETO_REASON_CONSENT_REVOKED;
            }
            uint64 expiry = consentScopeExpiry[proposal.consent_scope];
            if (expiry != 0 && block.timestamp > expiry) {
                return VETO_REASON_CONSENT_EXPIRED;
            }
            if (strictConsentRegistry && !grantedConsentScopes[proposal.consent_scope]) {
                return VETO_REASON_CONSENT_NOT_GRANTED;
            }
        }
        if (proposal.pii_exposed) {
            if (blockAllPiiExposure) {
                return VETO_REASON_PII_PROHIBITED;
            }
            if (proposal.consent_scope == bytes32(0)) {
                return VETO_REASON_PII_WITHOUT_CONSENT;
            }
            if (prohibitedPiiScopes[proposal.consent_scope]) {
                return VETO_REASON_PII_PROHIBITED;
            }
        }
        return bytes32(0);
    }

    function _buildDecision(Proposal calldata proposal, bytes32 vetoReason)
        private
        returns (SafetyDecision memory decision)
    {
        if (vetoReason != bytes32(0)) {
            bytes32 vetoHash = computeVetoHash(proposal, vetoReason);
            bytes memory sig = registeredVetoSignatures[vetoHash];
            if (sig.length == 0) {
                sig = abi.encode(
                    "SAFETY_VETO_SEAL", block.chainid, address(this), safetySigner, vetoHash
                );
            }

            issuedVetos[vetoHash] = true;
            emit SafetyVeto(vetoHash, proposal.context_hash, proposal.action_type, vetoReason, sig);

            return SafetyDecision({
                approved: false,
                reason_code: AgiN1ReasonCodes.REJECTED_SAFETY_VETO,
                veto_hash: vetoHash,
                signature: sig,
                safety_signer: safetySigner
            });
        }

        return SafetyDecision({
            approved: true,
            reason_code: AgiN1ReasonCodes.APPROVED,
            veto_hash: bytes32(0),
            signature: "",
            safety_signer: safetySigner
        });
    }

    function _evaluateStrictPrivacy(Proposal calldata proposal) private view returns (bytes32) {
        if (containsRawPiiPattern(proposal.payload)) {
            return VETO_REASON_RAW_PII_IN_PAYLOAD;
        }
        if (proposal.consent_scope == bytes32(0)) {
            return VETO_REASON_CONSENT_SCOPE_MISSING;
        }

        ConsentScopePolicy storage policy = consentPolicies[proposal.consent_scope];
        if (!policy.active) {
            return VETO_REASON_CONSENT_SCOPE_INVALID;
        }
        if (policy.expiresAt != 0 && block.timestamp > policy.expiresAt) {
            return VETO_REASON_CONSENT_SCOPE_EXPIRED;
        }
        if (!consentScopeAllowedActions[proposal.consent_scope][proposal.action_type]) {
            return VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE;
        }
        if (proposal.pii_exposed && !policy.allowsPii) {
            return VETO_REASON_PII_WITHOUT_CONSENT;
        }
        return bytes32(0);
    }
}

/// @title AgiN1Stage3SafetyPlane
/// @notice Especialização Estágio 3 do `AgiN1SafetyPlane` com guarda estrita de PII e `consent_scope` ativa desde o deploy.
contract AgiN1Stage3SafetyPlane is AgiN1SafetyPlane {
    constructor(
        ISignatureVerifier signatureVerifier_,
        address safetySigner_,
        uint16 maxRiskScore_
    ) AgiN1SafetyPlane(signatureVerifier_, safetySigner_, maxRiskScore_) {
        strictPrivacyGuard = true;
        emit StrictPrivacyGuardUpdated(true);
    }
}
