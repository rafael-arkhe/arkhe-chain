// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IOpenACVerifier} from "./IOpenACVerifier.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title LeanIMTPlus
/// @notice Registro incremental LeanIMT+ de emissores/credenciais, revogação verificável
///         e verificador de identidade OpenAC+ G0 com assinatura criptográfica do titular em modo fail-closed.
/// @dev Totalmente desacoplado de `WormGraphReceiptAnchor` / acumulador de recibos MMR.
///      Controlado exclusivamente por `onlyGovernance`, mantém separação criptográfica de
///      domínio entre folhas (`LEAF_DOMAIN`) e nós internos (`NODE_DOMAIN`), janela explícita
///      de histórico de raízes, revogação irreversível de emissores/folhas, vínculo de titular
///      por folha (`leafHolder`), validação de assinatura EIP-712 delegada a `ISignatureVerifier`
///      (sem `ecrecover` direto) e consumo único de `nullifier` por escopo `(chamador, policyId)`.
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
    event SignatureVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event CredentialHolderBound(
        bytes32 indexed issuerId, bytes32 indexed credentialLeaf, bytes32 indexed leafHash, address holder
    );
    event IdentityNullifierConsumed(
        address indexed scope, bytes32 indexed policyId, bytes32 indexed nullifier, bytes32 issuerId, bytes32 merkleRoot
    );

    bytes32 public constant LEAF_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_LEAF_V1");
    bytes32 public constant NODE_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_NODE_V1");
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");
    bytes32 public constant EIP712_NAME_HASH = keccak256("ArkheOpenACLeanIMTPlus");
    bytes32 public constant EIP712_VERSION_HASH = keccak256("1");
    bytes32 public constant IDENTITY_PROOF_TYPEHASH = keccak256(
        "IdentityProof(bytes32 nullifier,bytes32 policyId,bytes32 actionHash,bytes32 issuerId,bytes32 credentialLeaf,bytes32 merkleRoot,uint64 issuedAt,uint64 expiresAt)"
    );

    uint256 public constant MAX_TREE_DEPTH = 32;
    uint256 public constant MAX_ROOT_HISTORY_SIZE = 256;
    uint64 public constant DEFAULT_MAX_PROOF_TTL = 1 hours;
    uint256 public constant DEFAULT_ROOT_HISTORY_SIZE = 32;

    address public governance;
    ISignatureVerifier public signatureVerifier;
    uint64 public maxProofTtl;
    uint256 public rootHistorySize;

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
    mapping(bytes32 => address) public leafHolder;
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

    /// @notice Configura o verificador criptográfico de assinaturas (`ECDSAVerifier` ou roteador compatível).
    function setSignatureVerifier(ISignatureVerifier verifier_) external onlyGovernance {
        if (address(verifier_) == address(0)) revert ZeroAddress();
        address previous = address(signatureVerifier);
        signatureVerifier = verifier_;
        emit SignatureVerifierUpdated(previous, address(verifier_));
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
    /// @dev Folhas sem titular vinculado falham fechado na verificação G0 até que sejam registradas via `registerHolderCredentialLeaf`.
    function registerCredentialLeaf(bytes32 issuerId, bytes32 credentialLeaf)
        external
        onlyGovernance
        returns (uint256 leafIndex, bytes32 newRoot)
    {
        (leafIndex, newRoot,) = _registerLeaf(issuerId, credentialLeaf);
    }

    /// @notice Registra uma nova folha `(issuerId, credentialLeaf)` vinculada criptograficamente ao endereço `holder`.
    function registerHolderCredentialLeaf(bytes32 issuerId, bytes32 credentialLeaf, address holder)
        external
        onlyGovernance
        returns (uint256 leafIndex, bytes32 newRoot)
    {
        if (holder == address(0)) revert ZeroAddress();
        bytes32 leafHash;
        (leafIndex, newRoot, leafHash) = _registerLeaf(issuerId, credentialLeaf);
        leafHolder[leafHash] = holder;
        emit CredentialHolderBound(issuerId, credentialLeaf, leafHash, holder);
    }

    function _registerLeaf(bytes32 issuerId, bytes32 credentialLeaf)
        internal
        returns (uint256 leafIndex, bytes32 newRoot, bytes32 leafHash)
    {
        if (issuerId == bytes32(0)) revert InvalidIssuer();
        if (revokedIssuers[issuerId]) revert IssuerAlreadyRevoked();
        if (!authorizedIssuers[issuerId]) revert IssuerNotAuthorized();
        if (credentialLeaf == bytes32(0)) revert InvalidLeaf();

        leafHash = computeLeafHash(issuerId, credentialLeaf);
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

    /// @notice Calcula o separador de domínio EIP-712 vinculado a `block.chainid` e `address(this)`.
    function domainSeparator() public view returns (bytes32) {
        return keccak256(
            abi.encode(EIP712_DOMAIN_TYPEHASH, EIP712_NAME_HASH, EIP712_VERSION_HASH, block.chainid, address(this))
        );
    }

    /// @notice Calcula o digest EIP-712 da `IdentityProof` a ser assinado pelo titular da credencial.
    function computeIdentityProofDigest(
        bytes32 nullifier,
        bytes32 policyId,
        bytes32 actionHash,
        bytes32 issuerId,
        bytes32 credentialLeaf,
        bytes32 merkleRoot,
        uint64 issuedAt,
        uint64 expiresAt
    ) public view returns (bytes32) {
        bytes32 structHash = keccak256(
            abi.encode(
                IDENTITY_PROOF_TYPEHASH,
                nullifier,
                policyId,
                actionHash,
                issuerId,
                credentialLeaf,
                merkleRoot,
                issuedAt,
                expiresAt
            )
        );
        return keccak256(abi.encodePacked("\x19\x01", domainSeparator(), structHash));
    }

    /// @notice Decodifica o envelope de prova assinada `(signatureScheme, pubkey, signature)`.
    function decodeSignedProof(bytes calldata payload)
        external
        pure
        returns (bytes32 signatureScheme, bytes memory pubkey, bytes memory signature)
    {
        return abi.decode(payload, (bytes32, bytes, bytes));
    }

    /// @inheritdoc IOpenACVerifier
    function isProductionVerifier() external view override returns (bool) {
        return address(signatureVerifier) != address(0);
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

        if (address(signatureVerifier) == address(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        address expectedHolder = leafHolder[leafHash];
        if (expectedHolder == address(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        if (proof.proof.length < 96) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        bytes32 signatureScheme;
        bytes memory pubkey;
        bytes memory signature;
        try this.decodeSignedProof(proof.proof) returns (
            bytes32 decodedScheme, bytes memory decodedPubkey, bytes memory decodedSignature
        ) {
            signatureScheme = decodedScheme;
            pubkey = decodedPubkey;
            signature = decodedSignature;
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        if (pubkey.length != 20 || keccak256(pubkey) != keccak256(abi.encodePacked(expectedHolder))) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        bytes32 digest = computeIdentityProofDigest(
            proof.nullifier,
            proof.policyId,
            proof.actionHash,
            proof.issuerId,
            proof.credentialLeaf,
            proof.merkleRoot,
            proof.issuedAt,
            proof.expiresAt
        );
        try signatureVerifier.verify(digest, signature, pubkey, signatureScheme) returns (bool sigValid, bytes32) {
            if (!sigValid) {
                return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
            }
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _nullifierKey(address scope, bytes32 policyId, bytes32 nullifier) internal pure returns (bytes32) {
        return keccak256(abi.encode(scope, policyId, nullifier));
    }
}
