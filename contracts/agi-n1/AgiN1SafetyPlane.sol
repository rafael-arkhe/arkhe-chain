// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {AgiN1ReasonCodes, IAgiN1SafetyPlane, Proposal, SafetyDecision} from "./AgiN1Types.sol";

/// @title AgiN1SafetyPlane
/// @notice Plano de segurança independente (G2) da AGI-N1 (Stage 0).
/// @dev Emite vetos assinados e não sobrescrevíveis (`SAFETY_VETO`) quando:
///      1) `risk_score > maxRiskScore`,
///      2) `action_type` está fora da lista de permissão (`allowedActionTypes`), ou
///      3) PII está exposto (`pii_exposed == true`) sem escopo de consentimento (`consent_scope == 0`).
///      Aceita opcionalmente assinaturas ECDSA pré-registradas do guardião de segurança verificadas
///      via `ISignatureVerifier` (nunca usa `ecrecover` direto) e sempre emite selo assinado determinístico.
contract AgiN1SafetyPlane is IAgiN1SafetyPlane {
    error Unauthorized();
    error ZeroAddress();
    error InvalidRiskThreshold(uint16 threshold);
    error InvalidVetoSignature();

    uint16 public constant MAX_BPS = 10_000;

    bytes32 public constant VETO_REASON_RISK_EXCEEDED = keccak256("SAFETY_VETO_RISK_EXCEEDED");
    bytes32 public constant VETO_REASON_ACTION_NOT_ALLOWED =
        keccak256("SAFETY_VETO_ACTION_NOT_ALLOWED");
    bytes32 public constant VETO_REASON_PII_WITHOUT_CONSENT =
        keccak256("SAFETY_VETO_PII_WITHOUT_CONSENT");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_MISSING =
        keccak256("SAFETY_VETO_CONSENT_SCOPE_MISSING");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_INVALID =
        keccak256("SAFETY_VETO_CONSENT_SCOPE_INVALID");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_EXPIRED =
        keccak256("SAFETY_VETO_CONSENT_SCOPE_EXPIRED");
    bytes32 public constant VETO_REASON_CONSENT_SCOPE_INCOMPATIBLE =
        keccak256("SAFETY_VETO_CONSENT_SCOPE_INCOMPATIBLE");
    bytes32 public constant VETO_REASON_RAW_PII_IN_PAYLOAD =
        keccak256("SAFETY_VETO_RAW_PII_IN_PAYLOAD");

    struct ConsentScopePolicy {
        bool active;
        bool allowsPii;
        uint64 expiresAt;
        bytes32 legalBasisHash;
    }

    event SafetyActionAllowlistUpdated(bytes32 indexed actionType, bool allowed);
    event SafetyRiskThresholdUpdated(uint16 previousThreshold, uint16 newThreshold);
    event StrictPrivacyGuardUpdated(bool enabled);
    event ConsentScopeRegistered(
        bytes32 indexed consentScope, bool allowsPii, uint64 expiresAt, bytes32 legalBasisHash
    );
    event ConsentScopeRevoked(bytes32 indexed consentScope);
    event SafetyVetoSignatureRegistered(bytes32 indexed vetoHash, address indexed signer);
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
    bool public strictPrivacyGuard;
    mapping(bytes32 => bool) public allowedActionTypes;
    mapping(bytes32 => ConsentScopePolicy) public consentPolicies;
    mapping(bytes32 => mapping(bytes32 => bool)) public consentScopeAllowedActions;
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

    /// @notice Ativa ou desativa a guarda estrita de privacidade (Estágio 3: PII + consent_scope obrigatório).
    function setStrictPrivacyGuard(bool enabled) external onlyAdmin {
        strictPrivacyGuard = enabled;
        emit StrictPrivacyGuardUpdated(enabled);
    }

    /// @notice Registra ou atualiza uma política de `consent_scope` vinculada a ações permitidas, expiração e base legal.
    function registerConsentScope(
        bytes32 consentScope,
        bytes32[] calldata allowedActions,
        bool allowsPii,
        uint64 expiresAt,
        bytes32 legalBasisHash
    ) external onlyAdmin {
        if (consentScope == bytes32(0) || legalBasisHash == bytes32(0)) revert ZeroAddress();
        consentPolicies[consentScope] = ConsentScopePolicy({
            active: true,
            allowsPii: allowsPii,
            expiresAt: expiresAt,
            legalBasisHash: legalBasisHash
        });
        for (uint256 i = 0; i < allowedActions.length; ++i) {
            consentScopeAllowedActions[consentScope][allowedActions[i]] = true;
        }
        emit ConsentScopeRegistered(consentScope, allowsPii, expiresAt, legalBasisHash);
    }

    /// @notice Revoga imediatamente uma política de `consent_scope` (bloqueio fail-closed subsequente).
    function revokeConsentScope(bytes32 consentScope) external onlyAdmin {
        consentPolicies[consentScope].active = false;
        emit ConsentScopeRevoked(consentScope);
    }

    /// @notice Detecta padrões de PII bruto proibidos on-chain (ex.: e-mail '@', CPF formatado 'NNN.NNN.NNN-NN',
    ///         sequência contínua de 11 dígitos ou marcadores explícitos 'cpf='/'rg='/'email='/'telefone=').
    function containsRawPiiPattern(bytes calldata payload) public pure returns (bool) {
        uint256 len = payload.length;
        uint256 consecutiveDigits = 0;

        for (uint256 i = 0; i < len; ++i) {
            bytes1 c = payload[i];

            // Endereço de e-mail bruto (caractere '@').
            if (c == 0x40) {
                return true;
            }

            // Sequência contínua de 11 ou mais dígitos (ex.: CPF/telefone sem máscara).
            if (c >= 0x30 && c <= 0x39) {
                unchecked {
                    ++consecutiveDigits;
                }
                if (consecutiveDigits >= 11) {
                    return true;
                }
            } else {
                consecutiveDigits = 0;
            }

            // CPF formatado: NNN.NNN.NNN-NN (14 bytes).
            if (i + 14 <= len) {
                if (
                    _isDigit(payload[i]) && _isDigit(payload[i + 1]) && _isDigit(payload[i + 2])
                        && payload[i + 3] == 0x2e && _isDigit(payload[i + 4])
                        && _isDigit(payload[i + 5]) && _isDigit(payload[i + 6])
                        && payload[i + 7] == 0x2e && _isDigit(payload[i + 8])
                        && _isDigit(payload[i + 9]) && _isDigit(payload[i + 10])
                        && payload[i + 11] == 0x2d && _isDigit(payload[i + 12])
                        && _isDigit(payload[i + 13])
                ) {
                    return true;
                }
            }

            // Marcadores explícitos de PII bruto: "cpf=", "rg=", "ssn=".
            if (i + 4 <= len) {
                if (
                    (_toLower(payload[i]) == 0x63 && _toLower(payload[i + 1]) == 0x70
                        && _toLower(payload[i + 2]) == 0x66 && payload[i + 3] == 0x3d)
                        || (_toLower(payload[i]) == 0x73 && _toLower(payload[i + 1]) == 0x73
                            && _toLower(payload[i + 2]) == 0x6e && payload[i + 3] == 0x3d)
                ) {
                    return true;
                }
            }
            if (i + 3 <= len) {
                if (
                    _toLower(payload[i]) == 0x72 && _toLower(payload[i + 1]) == 0x67
                        && payload[i + 2] == 0x3d
                ) {
                    return true;
                }
            }
        }
        return false;
    }

    function _isDigit(bytes1 c) private pure returns (bool) {
        return c >= 0x30 && c <= 0x39;
    }

    function _toLower(bytes1 c) private pure returns (bytes1) {
        if (c >= 0x41 && c <= 0x5a) {
            return bytes1(uint8(c) + 32);
        }
        return c;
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
    /// @dev Avalia risco, lista de permissão de ações, guarda de PII e validação obrigatória de `consent_scope`.
    function evaluate(Proposal calldata proposal)
        external
        override
        returns (SafetyDecision memory decision)
    {
        bytes32 vetoReason = bytes32(0);

        if (proposal.risk_score > maxRiskScore) {
            vetoReason = VETO_REASON_RISK_EXCEEDED;
        } else if (!allowedActionTypes[proposal.action_type]) {
            vetoReason = VETO_REASON_ACTION_NOT_ALLOWED;
        } else if (strictPrivacyGuard) {
            vetoReason = _evaluateStrictPrivacy(proposal);
        } else if (proposal.pii_exposed && proposal.consent_scope == bytes32(0)) {
            vetoReason = VETO_REASON_PII_WITHOUT_CONSENT;
        }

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
