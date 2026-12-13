// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ReasonCodes} from "./ReasonCodes.sol";

/// @title AegisPolicyRegistry
/// @notice Registro imutável e versionado de políticas, afirmações tipadas e arestas tipadas AEGIS (Stage 3).
/// @dev Modela o hipergrafo operacional do whitepaper Cathedral-Arkhe (Part V, Cap. 25):
///      um objeto por afirmação (TypedClaim), arestas tipadas (EdgeKind) e histórico somente-acréscimo.
contract AegisPolicyRegistry {
    error Unauthorized();
    error ZeroAddress();
    error InvalidPolicy();
    error PolicyExpired();
    error PolicyVersionNotFound();
    error PolicyAlreadyRevoked();
    error InvalidClaim();
    error ClaimAlreadyExists();
    error ClaimNotFound();
    error EdgeAlreadyExists();

    /// @notice Níveis canônicos de risco operacional de políticas e afirmações AEGIS.
    enum RiskLevel {
        LOW,
        MEDIUM,
        HIGH,
        CRITICAL
    }

    /// @notice Tipos de afirmação (objetos do hipergrafo AEGIS).
    enum ClaimKind {
        PREDICTION,
        EQUATION,
        CONCEPT,
        REGIME,
        POLICY,
        EVIDENCE_BUNDLE,
        GOVERNANCE_RULE
    }

    /// @notice Tipos canônicos de arestas conforme cathedral-arkhe-whitepaper-v1.1.tex (Seção 25.3).
    enum EdgeKind {
        DERIVATION,
        DEPENDENCY,
        EVIDENCE,
        FALSIFICATION,
        INTERPRETATION,
        ANALOGY,
        GOVERNANCE,
        VISUALIZATION,
        CLASSIFICATION
    }

    /// @notice Registro imutável de uma versão de política AEGIS para auditoria de recibos.
    struct PolicyRecord {
        bytes32 policyId;
        uint256 version;
        bytes32 modelId;
        RiskLevel riskLevel;
        bytes32 actionScope;
        uint64 createdAt;
        uint64 expiresAt;
        address issuer;
        bytes32 metadataHash;
    }

    /// @notice Objeto imutável de afirmação tipada no hipergrafo AEGIS.
    struct TypedClaim {
        bytes32 claimId;
        ClaimKind kind;
        bytes32 policyId;
        uint256 policyVersion;
        RiskLevel riskLevel;
        bytes32 contentHash;
        uint64 recordedAt;
        address issuer;
    }

    /// @notice Aresta tipada imutável relacionando duas afirmações AEGIS.
    struct TypedEdge {
        bytes32 edgeId;
        bytes32 fromClaimId;
        bytes32 toClaimId;
        EdgeKind kind;
        uint64 recordedAt;
        address issuer;
    }

    event IssuerAuthorizationUpdated(address indexed issuer, bool authorized);

    event PolicyRegistered(
        bytes32 indexed policyId,
        uint256 indexed version,
        bytes32 indexed modelId,
        RiskLevel riskLevel,
        bytes32 actionScope,
        uint64 expiresAt,
        bytes32 metadataHash,
        address issuer
    );

    event PolicyRevoked(
        bytes32 indexed policyId,
        uint256 indexed version,
        bytes32 reasonCode,
        address indexed revoker
    );

    event ClaimRegistered(
        bytes32 indexed claimId,
        ClaimKind indexed kind,
        bytes32 indexed policyId,
        uint256 policyVersion,
        RiskLevel riskLevel,
        bytes32 contentHash,
        address issuer
    );

    event EdgeRegistered(
        bytes32 indexed edgeId,
        bytes32 indexed fromClaimId,
        bytes32 indexed toClaimId,
        EdgeKind kind,
        address issuer
    );

    address public immutable admin;
    mapping(address => bool) public authorizedIssuers;

    mapping(bytes32 => uint256) public latestVersion;
    mapping(bytes32 => mapping(uint256 => PolicyRecord)) private _policies;
    mapping(bytes32 => mapping(uint256 => bool)) private _revoked;

    mapping(bytes32 => TypedClaim) private _claims;
    mapping(bytes32 => TypedEdge) private _edges;

    constructor() {
        admin = msg.sender;
        authorizedIssuers[msg.sender] = true;
        emit IssuerAuthorizationUpdated(msg.sender, true);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    modifier onlyAuthorizedIssuer() {
        if (!authorizedIssuers[msg.sender]) revert Unauthorized();
        _;
    }

    /// @notice Autoriza ou revoga um emissor de políticas, afirmações e arestas AEGIS.
    function setAuthorizedIssuer(address issuer, bool authorized) external onlyAdmin {
        if (issuer == address(0)) revert ZeroAddress();
        authorizedIssuers[issuer] = authorized;
        emit IssuerAuthorizationUpdated(issuer, authorized);
    }

    /// @notice Registra uma nova versão imutável de política AEGIS (nunca sobrescreve versões anteriores).
    function registerPolicy(
        bytes32 policyId,
        bytes32 modelId,
        RiskLevel riskLevel,
        bytes32 actionScope,
        uint64 expiresAt,
        bytes32 metadataHash
    ) external onlyAuthorizedIssuer returns (uint256 version) {
        if (policyId == bytes32(0) || actionScope == bytes32(0)) {
            revert InvalidPolicy();
        }
        if (expiresAt <= block.timestamp) {
            revert PolicyExpired();
        }

        version = latestVersion[policyId] + 1;
        latestVersion[policyId] = version;

        _policies[policyId][version] = PolicyRecord({
            policyId: policyId,
            version: version,
            modelId: modelId,
            riskLevel: riskLevel,
            actionScope: actionScope,
            createdAt: uint64(block.timestamp),
            expiresAt: expiresAt,
            issuer: msg.sender,
            metadataHash: metadataHash
        });

        emit PolicyRegistered(
            policyId, version, modelId, riskLevel, actionScope, expiresAt, metadataHash, msg.sender
        );
    }

    /// @notice Revoga uma versão de política sem alterar o registro histórico imutável.
    function revokePolicyVersion(bytes32 policyId, uint256 version, bytes32 reasonCode)
        external
        onlyAuthorizedIssuer
    {
        if (version == 0 || version > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }
        if (_revoked[policyId][version]) {
            revert PolicyAlreadyRevoked();
        }
        _revoked[policyId][version] = true;
        emit PolicyRevoked(policyId, version, reasonCode, msg.sender);
    }

    /// @notice Registra uma afirmação tipada imutável vinculada a uma versão de política AEGIS.
    function registerClaim(
        bytes32 claimId,
        ClaimKind kind,
        bytes32 policyId,
        uint256 policyVersion,
        RiskLevel riskLevel,
        bytes32 contentHash
    ) external onlyAuthorizedIssuer {
        if (claimId == bytes32(0) || contentHash == bytes32(0)) {
            revert InvalidClaim();
        }
        if (_claims[claimId].recordedAt != 0) {
            revert ClaimAlreadyExists();
        }
        if (policyVersion == 0 || policyVersion > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }

        _claims[claimId] = TypedClaim({
            claimId: claimId,
            kind: kind,
            policyId: policyId,
            policyVersion: policyVersion,
            riskLevel: riskLevel,
            contentHash: contentHash,
            recordedAt: uint64(block.timestamp),
            issuer: msg.sender
        });

        emit ClaimRegistered(
            claimId, kind, policyId, policyVersion, riskLevel, contentHash, msg.sender
        );
    }

    /// @notice Registra uma aresta tipada imutável entre duas afirmações previamente registradas.
    function registerEdge(bytes32 fromClaimId, bytes32 toClaimId, EdgeKind kind)
        external
        onlyAuthorizedIssuer
        returns (bytes32 edgeId)
    {
        if (_claims[fromClaimId].recordedAt == 0 || _claims[toClaimId].recordedAt == 0) {
            revert ClaimNotFound();
        }

        edgeId = keccak256(abi.encode(fromClaimId, toClaimId, kind));
        if (_edges[edgeId].recordedAt != 0) {
            revert EdgeAlreadyExists();
        }

        _edges[edgeId] = TypedEdge({
            edgeId: edgeId,
            fromClaimId: fromClaimId,
            toClaimId: toClaimId,
            kind: kind,
            recordedAt: uint64(block.timestamp),
            issuer: msg.sender
        });

        emit EdgeRegistered(edgeId, fromClaimId, toClaimId, kind, msg.sender);
    }

    /// @notice Retorna o registro imutável de uma versão específica de política para auditoria.
    function getPolicyVersion(bytes32 policyId, uint256 version)
        external
        view
        returns (PolicyRecord memory)
    {
        if (version == 0 || version > latestVersion[policyId]) {
            revert PolicyVersionNotFound();
        }
        return _policies[policyId][version];
    }

    /// @notice Retorna a versão mais recente registrada de uma política.
    function getLatestPolicy(bytes32 policyId) external view returns (PolicyRecord memory) {
        uint256 version = latestVersion[policyId];
        if (version == 0) {
            revert PolicyVersionNotFound();
        }
        return _policies[policyId][version];
    }

    /// @notice Indica se uma versão específica de política foi revogada.
    function isPolicyVersionRevoked(bytes32 policyId, uint256 version) external view returns (bool) {
        return _revoked[policyId][version];
    }

    /// @notice Avalia se uma versão específica de política existe, não foi revogada e não expirou.
    function isPolicyVersionActive(bytes32 policyId, uint256 version)
        external
        view
        returns (bool active, bytes32 reasonCode)
    {
        if (policyId == bytes32(0) || version == 0 || version > latestVersion[policyId]) {
            return (false, ReasonCodes.REJECTED_UNKNOWN_POLICY);
        }
        if (_revoked[policyId][version]) {
            return (false, ReasonCodes.REJECTED_POLICY_REVOKED);
        }
        if (block.timestamp >= _policies[policyId][version].expiresAt) {
            return (false, ReasonCodes.REJECTED_POLICY_EXPIRED);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @notice Retorna uma afirmação tipada registrada.
    function getClaim(bytes32 claimId) external view returns (TypedClaim memory) {
        if (_claims[claimId].recordedAt == 0) {
            revert ClaimNotFound();
        }
        return _claims[claimId];
    }

    /// @notice Retorna uma aresta tipada registrada.
    function getEdge(bytes32 edgeId) external view returns (TypedEdge memory) {
        return _edges[edgeId];
    }
}
