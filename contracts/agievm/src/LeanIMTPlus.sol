// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IOpenACVerifier} from "./IOpenACVerifier.sol";
import {IProofSchemeVerifier, ITeeAttestationVerifier} from "./IProofSchemeVerifier.sol";
import {ProofSchemeRouter} from "./ProofSchemeRouter.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title LeanIMTPlus
/// @notice Registro incremental LeanIMT+ de emissores/credenciais, revogação verificável
///         e verificador criptográfico de identidade OpenAC+ G0 em modo fail-closed.
/// @dev Totalmente desacoplado de `WormGraphReceiptAnchor` / acumulador de recibos MMR.
///      Controlado exclusivamente por `onlyGovernance`, mantém separação criptográfica de
///      domínio entre folhas (`LEAF_DOMAIN`) e nós internos (`NODE_DOMAIN`), janela explícita
///      de histórico de raízes, revogação irreversível de emissores/folhas, consumo único
///      de `nullifier` por escopo `(chamador, policyId)` e verificação ZK/PQ via
///      `ProofSchemeRouter` com co-atestação TEE obrigatória para esquemas BN254.
contract LeanIMTPlus is IOpenACVerifier {
    error ZeroAddress();
    error Unauthorized();
    error InvalidIssuer();
    error IssuerNotAuthorized();
    error IssuerAlreadyRevoked();
    error InvalidLeaf();
    error LeafAlreadyExists();
    error LeafNotFound();
    error LeafAlreadyRevoked();
    error InvalidTtl();
    error InvalidRootHistorySize();
    error TreeDepthExceeded();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event IssuerUpdated(bytes32 indexed issuerId, bool active);
    event IssuerRevoked(bytes32 indexed issuerId, uint64 revocationEpoch, bytes32 revocationRoot);
    event CredentialLeafRegistered(
        bytes32 indexed issuerId,
        bytes32 indexed credentialLeaf,
        bytes32 indexed leafHash,
        uint256 leafIndex,
        bytes32 newRoot,
        uint256 treeDepth
    );
    event CredentialLeafRevoked(
        bytes32 indexed issuerId,
        bytes32 indexed credentialLeaf,
        bytes32 indexed leafHash,
        uint64 revocationEpoch,
        bytes32 revocationRoot
    );
    event MaxProofTtlUpdated(uint64 previousMaxTtl, uint64 newMaxTtl);
    event RootHistorySizeUpdated(uint256 previousSize, uint256 newSize);
    event ProofSchemeRouterUpdated(address indexed previousRouter, address indexed newRouter);
    event TeeAttestationVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event IdentityNullifierConsumed(
        address indexed scope, bytes32 indexed policyId, bytes32 indexed nullifier, bytes32 issuerId, bytes32 merkleRoot
    );

    bytes32 public constant LEAF_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_LEAF_V1");
    bytes32 public constant NODE_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_NODE_V1");
    bytes32 public constant IDENTITY_PROOF_DOMAIN = keccak256("ARKHE_OPENAC_G0_IDENTITY_PROOF_V1");

    uint256 public constant BN254_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    uint256 public constant MAX_TREE_DEPTH = 32;
    uint256 public constant MAX_ROOT_HISTORY_SIZE = 256;
    uint64 public constant DEFAULT_MAX_PROOF_TTL = 1 hours;
    uint256 public constant DEFAULT_ROOT_HISTORY_SIZE = 32;

    address public governance;
    uint64 public maxProofTtl;
    uint256 public rootHistorySize;
    IProofSchemeVerifier public proofSchemeRouter;
    ITeeAttestationVerifier public teeAttestationVerifier;

    uint256 public size;
    uint256 public depth;
    uint256 public rootSequence;
    bytes32 private _currentRoot;

    uint64 public revocationEpoch;
    bytes32 public revocationRoot;

    mapping(uint256 => bytes32) public sideNodes;
    mapping(bytes32 => uint256) public rootSequenceOf;
    mapping(bytes32 => uint256) public rootLeafCount;

    mapping(bytes32 => bool) public authorizedIssuers;
    mapping(bytes32 => bool) public revokedIssuers;
    mapping(bytes32 => bool) public leafExists;
    mapping(bytes32 => bool) public revokedLeaves;
    mapping(bytes32 => bool) private _consumedNullifiers;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, uint64 maxProofTtl_, uint256 rootHistorySize_) {
        if (governance_ == address(0)) revert ZeroAddress();
        uint64 effectiveTtl = maxProofTtl_ == 0 ? DEFAULT_MAX_PROOF_TTL : maxProofTtl_;
        uint256 effectiveWindow = rootHistorySize_ == 0 ? DEFAULT_ROOT_HISTORY_SIZE : rootHistorySize_;
        if (effectiveWindow > MAX_ROOT_HISTORY_SIZE) revert InvalidRootHistorySize();

        governance = governance_;
        maxProofTtl = effectiveTtl;
        rootHistorySize = effectiveWindow;

        emit GovernanceUpdated(address(0), governance_);
        emit MaxProofTtlUpdated(0, effectiveTtl);
        emit RootHistorySizeUpdated(0, effectiveWindow);
    }

    /// @notice Transfere a autoridade de governança do registro LeanIMT+.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Atualiza o TTL máximo permitido para provas `IdentityProof`.
    function setMaxProofTtl(uint64 newMaxProofTtl) external onlyGovernance {
        if (newMaxProofTtl == 0) revert InvalidTtl();
        uint64 previous = maxProofTtl;
        maxProofTtl = newMaxProofTtl;
        emit MaxProofTtlUpdated(previous, newMaxProofTtl);
    }

    /// @notice Atualiza o tamanho da janela explícita de histórico de raízes aceitas.
    function setRootHistorySize(uint256 newSize) external onlyGovernance {
        if (newSize == 0 || newSize > MAX_ROOT_HISTORY_SIZE) revert InvalidRootHistorySize();
        uint256 previous = rootHistorySize;
        rootHistorySize = newSize;
        emit RootHistorySizeUpdated(previous, newSize);
    }

    /// @notice Configura o roteador multi-esquema (`ProofSchemeRouter`) usado na verificação ZK/PQ de G0.
    function setProofSchemeRouter(IProofSchemeVerifier router_) external onlyGovernance {
        if (address(router_) == address(0)) revert ZeroAddress();
        address previous = address(proofSchemeRouter);
        proofSchemeRouter = router_;
        emit ProofSchemeRouterUpdated(previous, address(router_));
    }

    /// @notice Configura o verificador de co-atestação TEE WAVS/SGX (`ITeeAttestationVerifier`) de G0.
    function setTeeAttestationVerifier(ITeeAttestationVerifier verifier_) external onlyGovernance {
        if (address(verifier_) == address(0)) revert ZeroAddress();
        address previous = address(teeAttestationVerifier);
        teeAttestationVerifier = verifier_;
        emit TeeAttestationVerifierUpdated(previous, address(verifier_));
    }

    /// @notice Autoriza ou desativa um emissor de credenciais; emissores revogados não podem ser reativados.
    function setIssuer(bytes32 issuerId, bool active) external onlyGovernance {
        if (issuerId == bytes32(0)) revert InvalidIssuer();
        if (active && revokedIssuers[issuerId]) revert IssuerAlreadyRevoked();
        authorizedIssuers[issuerId] = active;
        emit IssuerUpdated(issuerId, active);
    }

    /// @notice Revoga permanentemente um emissor e atualiza a âncora de revogação (`revocationRoot`).
    function revokeIssuer(bytes32 issuerId) external onlyGovernance {
        if (issuerId == bytes32(0)) revert InvalidIssuer();
        if (revokedIssuers[issuerId]) revert IssuerAlreadyRevoked();

        authorizedIssuers[issuerId] = false;
        revokedIssuers[issuerId] = true;
        revocationEpoch += 1;
        revocationRoot = keccak256(abi.encode(revocationRoot, revocationEpoch, bytes32("ISSUER"), issuerId));

        emit IssuerRevoked(issuerId, revocationEpoch, revocationRoot);
    }

    /// @notice Registra uma nova folha `(issuerId, credentialLeaf)` na árvore LeanIMT com atualização incremental da raiz.
    function registerCredentialLeaf(bytes32 issuerId, bytes32 credentialLeaf)
        external
        onlyGovernance
        returns (uint256 leafIndex, bytes32 newRoot)
    {
        if (issuerId == bytes32(0)) revert InvalidIssuer();
        if (revokedIssuers[issuerId]) revert IssuerAlreadyRevoked();
        if (!authorizedIssuers[issuerId]) revert IssuerNotAuthorized();
        if (credentialLeaf == bytes32(0)) revert InvalidLeaf();

        bytes32 leafHash = computeLeafHash(issuerId, credentialLeaf);
        if (leafExists[leafHash]) revert LeafAlreadyExists();

        leafIndex = size;
        uint256 treeDepth = depth;
        if ((uint256(1) << treeDepth) < leafIndex + 1) {
            treeDepth += 1;
            if (treeDepth > MAX_TREE_DEPTH) revert TreeDepthExceeded();
        }

        bytes32 node = leafHash;
        for (uint256 level = 0; level < treeDepth; level++) {
            if (((leafIndex >> level) & 1) == 1) {
                node = computeNodeHash(sideNodes[level], node);
            } else {
                sideNodes[level] = node;
            }
        }

        leafExists[leafHash] = true;
        size = leafIndex + 1;
        depth = treeDepth;
        sideNodes[treeDepth] = node;
        _currentRoot = node;
        rootSequence += 1;
        rootSequenceOf[node] = rootSequence;
        rootLeafCount[node] = size;

        newRoot = node;
        emit CredentialLeafRegistered(issuerId, credentialLeaf, leafHash, leafIndex, newRoot, treeDepth);
    }

    /// @notice Revoga uma folha de credencial registrada e atualiza a raiz verificável de revogação.
    function revokeCredentialLeaf(bytes32 issuerId, bytes32 credentialLeaf) external onlyGovernance {
        if (issuerId == bytes32(0)) revert InvalidIssuer();
        if (credentialLeaf == bytes32(0)) revert InvalidLeaf();

        bytes32 leafHash = computeLeafHash(issuerId, credentialLeaf);
        if (!leafExists[leafHash]) revert LeafNotFound();
        if (revokedLeaves[leafHash]) revert LeafAlreadyRevoked();

        revokedLeaves[leafHash] = true;
        revocationEpoch += 1;
        revocationRoot = keccak256(abi.encode(revocationRoot, revocationEpoch, bytes32("LEAF"), leafHash));

        emit CredentialLeafRevoked(issuerId, credentialLeaf, leafHash, revocationEpoch, revocationRoot);
    }

    /// @notice Calcula o hash canônico de folha com separação de domínio vinculando `(issuerId, credentialLeaf)`.
    function computeLeafHash(bytes32 issuerId, bytes32 credentialLeaf) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_DOMAIN, issuerId, credentialLeaf));
    }

    /// @notice Calcula o hash canônico de nó interno LeanIMT com separação de domínio.
    function computeNodeHash(bytes32 left, bytes32 right) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(NODE_DOMAIN, left, right));
    }

    /// @notice Calcula o resumo canônico da ação/identidade vinculado à cadeia, contrato,
    ///         nullifier, política, ação, emissor, raiz Merkle e janela de TTL.
    function computeIdentityActionDigest(
        bytes32 nullifier,
        bytes32 policyId,
        bytes32 actionHash,
        bytes32 issuerId,
        bytes32 merkleRoot,
        uint64 issuedAt,
        uint64 expiresAt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                IDENTITY_PROOF_DOMAIN,
                block.chainid,
                address(this),
                nullifier,
                policyId,
                actionHash,
                issuerId,
                merkleRoot,
                issuedAt,
                expiresAt
            )
        );
    }

    /// @notice Deriva o vetor canônico de entradas públicas ZK/PQ (`[actionDigest mod r, nullifier mod r]`)
    ///         compatível com BN254 Groth16, BLS12-381 Groth16 e PQ STARK.
    function computeIdentityPublicInputs(bytes32 actionDigest, bytes32 nullifier)
        public
        pure
        returns (bytes32[] memory publicInputs)
    {
        publicInputs = new bytes32[](2);
        publicInputs[0] = bytes32(uint256(actionDigest) % BN254_SCALAR_FIELD);
        publicInputs[1] = bytes32(uint256(nullifier) % BN254_SCALAR_FIELD);
    }

    /// @inheritdoc IOpenACVerifier
    function currentRoot() external view override returns (bytes32) {
        return _currentRoot;
    }

    /// @inheritdoc IOpenACVerifier
    function isKnownRoot(bytes32 root) public view override returns (bool) {
        if (root == bytes32(0) || rootSequence == 0) {
            return false;
        }
        uint256 seq = rootSequenceOf[root];
        if (seq == 0) {
            return false;
        }
        return rootSequence - seq < rootHistorySize;
    }

    /// @inheritdoc IOpenACVerifier
    function isProductionVerifier() external pure override returns (bool) {
        return true;
    }

    /// @inheritdoc IOpenACVerifier
    function isNullifierConsumed(address scope, bytes32 policyId, bytes32 nullifier)
        external
        view
        override
        returns (bool)
    {
        return _consumedNullifiers[_nullifierKey(scope, policyId, nullifier)];
    }

    /// @notice Retorna verdadeiro se uma folha `(issuerId, credentialLeaf)` ou seu emissor estiver revogado.
    function isCredentialRevoked(bytes32 issuerId, bytes32 credentialLeaf) external view returns (bool) {
        if (revokedIssuers[issuerId]) {
            return true;
        }
        return revokedLeaves[computeLeafHash(issuerId, credentialLeaf)];
    }

    /// @notice Verifica uma prova de inclusão LeanIMT contra uma raiz registrada.
    /// @dev Em LeanIMT, nós esquerdos sem irmão direito são promovidos sem hash com zero (`sibling == bytes32(0)`).
    ///      Um filho direito (`isRight == true`) nunca pode ter `sibling == bytes32(0)`.
    function verifyInclusionProof(
        bytes32 issuerId,
        bytes32 credentialLeaf,
        uint256 leafIndex,
        bytes32[] calldata siblings,
        bytes32 merkleRoot
    ) public view returns (bool) {
        if (merkleRoot == bytes32(0) || siblings.length > MAX_TREE_DEPTH) {
            return false;
        }
        uint256 maxLeaves = rootLeafCount[merkleRoot];
        if (maxLeaves == 0 || leafIndex >= maxLeaves) {
            return false;
        }

        bytes32 computed = computeLeafHash(issuerId, credentialLeaf);
        for (uint256 level = 0; level < siblings.length; level++) {
            bytes32 sibling = siblings[level];
            bool isRight = ((leafIndex >> level) & 1) == 1;
            if (sibling == bytes32(0)) {
                if (isRight) {
                    return false;
                }
            } else {
                computed = isRight ? computeNodeHash(sibling, computed) : computeNodeHash(computed, sibling);
            }
        }
        return computed == merkleRoot;
    }

    /// @inheritdoc IOpenACVerifier
    function verifyIdentity(IdentityProof calldata proof, bytes32 expectedPolicyId, bytes32 expectedActionHash)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return _validateIdentity(msg.sender, proof, expectedPolicyId, expectedActionHash);
    }

    /// @inheritdoc IOpenACVerifier
    function verifyAndConsumeIdentity(
        IdentityProof calldata proof,
        bytes32 expectedPolicyId,
        bytes32 expectedActionHash
    ) external override returns (bool valid, bytes32 reasonCode) {
        (valid, reasonCode) = _validateIdentity(msg.sender, proof, expectedPolicyId, expectedActionHash);
        if (!valid) {
            return (false, reasonCode);
        }

        bytes32 key = _nullifierKey(msg.sender, expectedPolicyId, proof.nullifier);
        _consumedNullifiers[key] = true;

        emit IdentityNullifierConsumed(msg.sender, expectedPolicyId, proof.nullifier, proof.issuerId, proof.merkleRoot);
        return (true, ReasonCodes.APPROVED);
    }

    function _validateIdentity(
        address scope,
        IdentityProof calldata proof,
        bytes32 expectedPolicyId,
        bytes32 expectedActionHash
    ) internal view returns (bool valid, bytes32 reasonCode) {
        if (proof.nullifier == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        if (
            expectedPolicyId == bytes32(0) || expectedActionHash == bytes32(0) || proof.policyId != expectedPolicyId
                || proof.actionHash != expectedActionHash
        ) {
            return (false, ReasonCodes.REJECTED_IDENTITY_POLICY_MISMATCH);
        }

        if (
            proof.issuedAt == 0 || proof.expiresAt == 0 || proof.expiresAt <= proof.issuedAt
                || proof.issuedAt > block.timestamp || block.timestamp > proof.expiresAt
                || uint256(proof.expiresAt - proof.issuedAt) > uint256(maxProofTtl)
        ) {
            return (false, ReasonCodes.REJECTED_IDENTITY_EXPIRED);
        }

        if (_consumedNullifiers[_nullifierKey(scope, expectedPolicyId, proof.nullifier)]) {
            return (false, ReasonCodes.REJECTED_IDENTITY_NULLIFIER_REPLAY);
        }

        if (proof.issuerId == bytes32(0) || proof.credentialLeaf == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);
        }

        if (revokedIssuers[proof.issuerId]) {
            return (false, ReasonCodes.REJECTED_IDENTITY_REVOKED);
        }

        if (!authorizedIssuers[proof.issuerId]) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);
        }

        bytes32 leafHash = computeLeafHash(proof.issuerId, proof.credentialLeaf);
        if (revokedLeaves[leafHash]) {
            return (false, ReasonCodes.REJECTED_IDENTITY_REVOKED);
        }

        if (!isKnownRoot(proof.merkleRoot)) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);
        }

        if (!verifyInclusionProof(
                proof.issuerId, proof.credentialLeaf, proof.leafIndex, proof.merkleSiblings, proof.merkleRoot
            )) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        address routerAddr = address(proofSchemeRouter);
        if (routerAddr == address(0) || routerAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        (bool decoded, bytes32 proofSchemeId, bytes memory proofEnvelope, bytes memory teeAttestation) =
            _decodeProofEnvelope(proof.proof);
        if (!decoded || proofSchemeId == bytes32(0) || proofEnvelope.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        bool requiresTee = true;
        try ProofSchemeRouter(routerAddr).evaluateSchemePolicy(proofSchemeId) returns (
            bool policyActive, bytes32 policyReason, bool schemeRequiresTee
        ) {
            if (!policyActive) {
                return
                    (false, policyReason == bytes32(0) ? ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME : policyReason);
            }
            requiresTee = schemeRequiresTee;
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        // Defesa em profundidade imutável: esquemas BN254 sempre exigem co-atestação TEE.
        if (
            proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16
                || proofSchemeId == ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1
        ) {
            requiresTee = true;
        }

        if (requiresTee) {
            if (teeAttestation.length == 0) {
                return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
            }
            address teeAddr = address(teeAttestationVerifier);
            if (teeAddr == address(0) || teeAddr.code.length == 0) {
                return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
            }
        }

        bytes32 actionDigest = computeIdentityActionDigest(
            proof.nullifier,
            proof.policyId,
            proof.actionHash,
            proof.issuerId,
            proof.merkleRoot,
            proof.issuedAt,
            proof.expiresAt
        );
        bytes32[] memory publicInputs = computeIdentityPublicInputs(actionDigest, proof.nullifier);

        try proofSchemeRouter.verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs) returns (
            bool proofOk, bytes32 proofReason
        ) {
            if (!proofOk) {
                return (false, proofReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF : proofReason);
            }
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        if (requiresTee) {
            bytes32 proofDigest = keccak256(proofEnvelope);
            try teeAttestationVerifier.verifyTeeAttestation(
                proofSchemeId, actionDigest, proofDigest, teeAttestation
            ) returns (
                bool teeOk, bytes32 teeReason
            ) {
                if (!teeOk) {
                    return (false, teeReason == bytes32(0) ? ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION : teeReason);
                }
            } catch {
                return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            }
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Decodifica em modo fail-closed o envelope tipado `(bytes32 proofSchemeId, bytes proofEnvelope, bytes teeAttestation)`
    ///      sem reverter diante de payloads malformados (ex.: compromissos legados de 32 bytes da Fase 0).
    function _decodeProofEnvelope(bytes calldata raw)
        internal
        pure
        returns (bool ok, bytes32 proofSchemeId, bytes memory proofEnvelope, bytes memory teeAttestation)
    {
        if (raw.length < 96) {
            return (false, bytes32(0), "", "");
        }

        uint256 envOffset;
        uint256 teeOffset;
        assembly {
            envOffset := calldataload(add(raw.offset, 0x20))
            teeOffset := calldataload(add(raw.offset, 0x40))
        }

        if (envOffset < 96 || teeOffset < 96) {
            return (false, bytes32(0), "", "");
        }
        if (envOffset > raw.length - 32 || teeOffset > raw.length - 32) {
            return (false, bytes32(0), "", "");
        }

        uint256 envLen;
        uint256 teeLen;
        assembly {
            envLen := calldataload(add(raw.offset, envOffset))
            teeLen := calldataload(add(raw.offset, teeOffset))
        }

        if (envLen > raw.length - envOffset - 32 || teeLen > raw.length - teeOffset - 32) {
            return (false, bytes32(0), "", "");
        }

        (proofSchemeId, proofEnvelope, teeAttestation) = abi.decode(raw, (bytes32, bytes, bytes));
        return (true, proofSchemeId, proofEnvelope, teeAttestation);
    }

    function _nullifierKey(address scope, bytes32 policyId, bytes32 nullifier) internal pure returns (bytes32) {
        return keccak256(abi.encode(scope, policyId, nullifier));
    }
}
