// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IOpenACVerifier} from "../../src/IOpenACVerifier.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title MockPhase0OpenACVerifier
/// @notice Simulador isolado da Fase 0 do OpenAC+ exclusivamente para testes de contrato e regressão.
/// @dev Retorna `isProductionVerifier() == false` e é bloqueado em modo fail-closed por
///      `ActionGate.setOpenACVerifier`. Nunca deve ser implantado em produção.
contract MockPhase0OpenACVerifier is IOpenACVerifier {
    bytes32 public constant LEAF_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_LEAF_V1");
    bytes32 public constant NODE_DOMAIN = keccak256("ARKHE_OPENAC_LEANIMT_NODE_V1");
    bytes32 public constant PHASE0_PROOF_DOMAIN = keccak256("ARKHE_OPENAC_G0_PHASE0_PROOF_V1");

    uint64 public maxProofTtl;
    bytes32 private _currentRoot;
    mapping(bytes32 => bool) public knownRoots;
    mapping(bytes32 => bool) public authorizedIssuers;
    mapping(bytes32 => bool) private _consumedNullifiers;

    constructor(uint64 maxProofTtl_) {
        maxProofTtl = maxProofTtl_ == 0 ? 1 hours : maxProofTtl_;
    }

    function setIssuer(bytes32 issuerId, bool active) external {
        authorizedIssuers[issuerId] = active;
    }

    function registerCredentialLeaf(bytes32 issuerId, bytes32 credentialLeaf)
        external
        returns (uint256 leafIndex, bytes32 newRoot)
    {
        bytes32 leafHash = computeLeafHash(issuerId, credentialLeaf);
        leafIndex = 0;
        newRoot = leafHash;
        _currentRoot = newRoot;
        knownRoots[newRoot] = true;
    }

    function computeLeafHash(bytes32 issuerId, bytes32 credentialLeaf) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(LEAF_DOMAIN, issuerId, credentialLeaf));
    }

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

    /// @inheritdoc IOpenACVerifier
    function isProductionVerifier() external pure override returns (bool) {
        return false;
    }

    /// @inheritdoc IOpenACVerifier
    function currentRoot() external view override returns (bytes32) {
        return _currentRoot;
    }

    /// @inheritdoc IOpenACVerifier
    function isKnownRoot(bytes32 root) external view override returns (bool) {
        return knownRoots[root];
    }

    /// @inheritdoc IOpenACVerifier
    function isNullifierConsumed(address scope, bytes32 policyId, bytes32 nullifier)
        external
        view
        override
        returns (bool)
    {
        return _consumedNullifiers[keccak256(abi.encode(scope, policyId, nullifier))];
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
        _consumedNullifiers[keccak256(abi.encode(msg.sender, expectedPolicyId, proof.nullifier))] = true;
        return (true, ReasonCodes.APPROVED);
    }

    function _validate(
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
        if (_consumedNullifiers[keccak256(abi.encode(scope, expectedPolicyId, proof.nullifier))]) {
            return (false, ReasonCodes.REJECTED_IDENTITY_NULLIFIER_REPLAY);
        }
        if (!authorizedIssuers[proof.issuerId] || !knownRoots[proof.merkleRoot]) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);
        }
        if (proof.proof.length != 32) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        bytes32 expectedCommitment = computePhase0ProofCommitment(
            proof.nullifier,
            proof.policyId,
            proof.actionHash,
            proof.issuerId,
            proof.credentialLeaf,
            proof.merkleRoot,
            proof.issuedAt,
            proof.expiresAt
        );
        if (abi.decode(proof.proof, (bytes32)) != expectedCommitment) {
            return (false, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
        }
        return (true, ReasonCodes.APPROVED);
    }
}
