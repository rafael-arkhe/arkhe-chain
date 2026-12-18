// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IOpenACVerifier} from "../../src/IOpenACVerifier.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title MockPhase0OpenACVerifier
/// @notice Simulador isolado de testes para compromissos públicos Fase 0 de `IOpenACVerifier`.
/// @dev Retorna `isProductionVerifier() == false` para garantir que `ActionGate.setOpenACVerifier`
///      sempre rejeite este contrato em modo fail-closed. Uso restrito a testes de contrato.
contract MockPhase0OpenACVerifier is IOpenACVerifier {
    bytes32 public constant LEAF_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_LEAF_V1");
    bytes32 public constant PHASE0_PROOF_DOMAIN = keccak256("ARKHE_OPENAC_G0_PHASE0_PROOF_V1");

    uint64 public maxProofTtl;
    bytes32 private _currentRoot;

    mapping(bytes32 => bool) public knownRoots;
    mapping(bytes32 => bool) public authorizedIssuers;
    mapping(bytes32 => bool) public revokedIssuers;
    mapping(bytes32 => bool) public revokedLeaves;
    mapping(bytes32 => bool) private _consumedNullifiers;

    constructor(uint64 maxProofTtl_) {
        maxProofTtl = maxProofTtl_ == 0 ? 1 hours : maxProofTtl_;
    }

    /// @notice Autoriza ou desativa um emissor no simulador de teste.
    function setIssuer(bytes32 issuerId, bool active) external {
        authorizedIssuers[issuerId] = active;
    }

    /// @notice Revoga um emissor no simulador de teste.
    function revokeIssuer(bytes32 issuerId) external {
        authorizedIssuers[issuerId] = false;
        revokedIssuers[issuerId] = true;
    }

    /// @notice Registra uma raiz de folha única no simulador de teste.
    function registerSingleLeaf(bytes32 issuerId, bytes32 credentialLeaf) external returns (bytes32 root) {
        root = computeLeafHash(issuerId, credentialLeaf);
        _currentRoot = root;
        knownRoots[root] = true;
    }

    /// @notice Revoga uma folha no simulador de teste.
    function revokeLeaf(bytes32 issuerId, bytes32 credentialLeaf) external {
        revokedLeaves[computeLeafHash(issuerId, credentialLeaf)] = true;
    }

    /// @notice Calcula o hash canônico de folha para o simulador de teste.
    function computeLeafHash(bytes32 issuerId, bytes32 credentialLeaf) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_DOMAIN, issuerId, credentialLeaf));
    }

    /// @notice Calcula o compromisso determinístico de teste Fase 0 (sem segredo ZK nem TEE).
    function computePhase0ProofCommitment(
        bytes32 nullifier,
        bytes32 policyId,
        bytes32 actionHash,
        bytes32 issuerId,
        bytes32 credentialLeaf,
        bytes32 merkleRoot,
        uint64 issuedAt,
        uint64 expiresAt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                PHASE0_PROOF_DOMAIN,
                block.chainid,
                address(this),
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
    }

    /// @notice Constrói uma `IdentityProof` Fase 0 exclusiva para testes de contrato sobre este simulador.
    function buildPhase0IdentityProof(
        bytes32 nullifier,
        bytes32 policyId,
        bytes32 actionHash,
        bytes32 issuerId,
        bytes32 credentialLeaf,
        bytes32 merkleRoot,
        uint64 issuedAt,
        uint64 expiresAt
    ) external view returns (IdentityProof memory) {
        bytes32 commitment = computePhase0ProofCommitment(
            nullifier, policyId, actionHash, issuerId, credentialLeaf, merkleRoot, issuedAt, expiresAt
        );
        return IdentityProof({
            nullifier: nullifier,
            policyId: policyId,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: credentialLeaf,
            merkleRoot: merkleRoot,
            leafIndex: 0,
            merkleSiblings: new bytes32[](0),
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            proof: abi.encode(commitment)
        });
    }

    /// @inheritdoc IOpenACVerifier
    function currentRoot() external view override returns (bytes32) {
        return _currentRoot;
    }

    /// @inheritdoc IOpenACVerifier
    function isKnownRoot(bytes32 root) external view override returns (bool) {
        return root != bytes32(0) && knownRoots[root];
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

    /// @inheritdoc IOpenACVerifier
    function isProductionVerifier() external pure override returns (bool) {
        return false;
    }

    /// @inheritdoc IOpenACVerifier
    function verifyIdentity(IdentityProof calldata proof, bytes32 expectedPolicyId, bytes32 expectedActionHash)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return _validate(msg.sender, proof, expectedPolicyId, expectedActionHash);
    }

    /// @inheritdoc IOpenACVerifier
    function verifyAndConsumeIdentity(
        IdentityProof calldata proof,
        bytes32 expectedPolicyId,
        bytes32 expectedActionHash
    ) external override returns (bool valid, bytes32 reasonCode) {
        (valid, reasonCode) = _validate(msg.sender, proof, expectedPolicyId, expectedActionHash);
        if (!valid) {
            return (false, reasonCode);
        }
        _consumedNullifiers[_nullifierKey(msg.sender, expectedPolicyId, proof.nullifier)] = true;
        return (true, ReasonCodes.APPROVED);
    }

    function _validate(
        address scope,
        IdentityProof calldata proof,
        bytes32 expectedPolicyId,
        bytes32 expectedActionHash
    ) internal view returns (bool, bytes32) {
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
        if (revokedLeaves[computeLeafHash(proof.issuerId, proof.credentialLeaf)]) {
            return (false, ReasonCodes.REJECTED_IDENTITY_REVOKED);
        }
        if (!knownRoots[proof.merkleRoot]) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);
        }
        if (
            proof.merkleSiblings.length != 0
                || computeLeafHash(proof.issuerId, proof.credentialLeaf) != proof.merkleRoot
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        if (proof.proof.length != 32) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        bytes32 expected = computePhase0ProofCommitment(
            proof.nullifier,
            proof.policyId,
            proof.actionHash,
            proof.issuerId,
            proof.credentialLeaf,
            proof.merkleRoot,
            proof.issuedAt,
            proof.expiresAt
        );
        if (abi.decode(proof.proof, (bytes32)) != expected) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        return (true, ReasonCodes.APPROVED);
    }

    function _nullifierKey(address scope, bytes32 policyId, bytes32 nullifier) internal pure returns (bytes32) {
        return keccak256(abi.encode(scope, policyId, nullifier));
    }
}
