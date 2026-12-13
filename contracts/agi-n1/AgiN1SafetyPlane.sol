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

    event SafetyActionAllowlistUpdated(bytes32 indexed actionType, bool allowed);
    event SafetyRiskThresholdUpdated(uint16 previousThreshold, uint16 newThreshold);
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
    mapping(bytes32 => bool) public allowedActionTypes;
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
    /// @dev Avalia risco, lista de permissão de ações e exposição de PII sem consentimento.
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
}
