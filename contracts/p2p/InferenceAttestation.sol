// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title InferenceAttestation
 * @notice Trustless on-chain inference attestation registry verifying AFiR, Intel TDX quote,
 *         and ZKML proof claims via the shared SNARK verifier contract (`ArkheZkVerifier`).
 * @dev Security model:
 *      - Permissionless submission: any relayer or inference node may anchor an attestation
 *        by submitting a valid SNARK proof via `recordAttestationWithProof`.
 *      - No single EOA `admin`: per-route program verification keys (`vkeys`) and attestation
 *        revocations are controlled exclusively by timelocked `Governance.sol` proposals.
 */
contract InferenceAttestation {
    enum ProvenanceRoute {
        AfirDefault,
        TeeAccelerated,
        ZkmlCertified
    }

    struct Attestation {
        bytes32 inferenceRoot;
        string modelWeightsCid;
        ProvenanceRoute provenanceRoute;
        bytes32 proofDigest;
        bytes32 measurementDigest;
        bytes32 proverPubkeyHash;
        address submitter;
        uint256 timestamp;
        uint256 vkeyVersion;
        bool cryptographicallyVerified;
        bool exists;
        bool revoked;
    }

    struct InferencePublicValues {
        bytes32 workloadId;
        uint64 abiVersion;
        uint256 chainId;
        address verifyingContract;
        bytes32 inferenceRoot;
        bytes32 modelWeightsCidHash;
        ProvenanceRoute provenanceRoute;
        bytes32 proofDigest;
        bytes32 measurementDigest;
        bytes32 proverPubkeyHash;
    }

    uint64 public constant ZKVM_JOURNAL_ABI_VERSION = 1;
    bytes32 public constant INFERENCE_CLAIM_WORKLOAD_ID =
        0x0661f0a2a20e7de53755b1370e4dc5d49ca5eaf47ac41ec24a9464c74dd057f3;

    IZkVerifier public immutable verifier;
    address public immutable governance;
    uint256 public attestationCount;

    mapping(ProvenanceRoute => bytes32) public routeVKeys;
    mapping(ProvenanceRoute => uint256) public routeVKeyVersion;
    mapping(bytes32 => Attestation) public attestations;

    error UnauthorizedGovernance();
    error ZeroAddress();
    error InvalidVKey();
    error EmptyModelWeightsCid();
    error InvalidChainId();
    error InvalidVerifyingContract();
    error WorkloadIdMismatch();
    error UnsupportedAbiVersion();
    error ModelWeightsCidMismatch();
    error RouteVKeyNotConfigured();
    error InvalidProof();
    error AttestationNotFound();
    error AttestationAlreadyRevoked();
    error AttestationAlreadyRecorded();

    event RouteVKeyRotated(
        ProvenanceRoute indexed route, uint256 indexed version, bytes32 previousVKey, bytes32 newVKey
    );
    event AttestationRevoked(bytes32 indexed attestationId, address indexed revokedBy);
    event InferenceAttested(
        bytes32 indexed attestationId,
        bytes32 indexed inferenceRoot,
        string modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes32 proverPubkeyHash,
        address indexed submitter,
        uint256 vkeyVersion,
        uint256 timestamp
    );

    modifier onlyGovernance() {
        if (msg.sender != governance) revert UnauthorizedGovernance();
        _;
    }

    constructor(IZkVerifier _verifier, address _governance, bytes32 _afirVKey, bytes32 _tdxVKey, bytes32 _zkmlVKey) {
        if (address(_verifier) == address(0) || _governance == address(0)) revert ZeroAddress();
        if (_afirVKey == bytes32(0) || _tdxVKey == bytes32(0) || _zkmlVKey == bytes32(0)) {
            revert InvalidVKey();
        }

        verifier = _verifier;
        governance = _governance;

        _setRouteVKey(ProvenanceRoute.AfirDefault, _afirVKey);
        _setRouteVKey(ProvenanceRoute.TeeAccelerated, _tdxVKey);
        _setRouteVKey(ProvenanceRoute.ZkmlCertified, _zkmlVKey);
    }

    /**
     * @notice Rotates the program verification key for a provenance route.
     * @dev Callable exclusively by `Governance.sol` after a timelocked BFT proposal passes.
     */
    function rotateRouteVKey(ProvenanceRoute route, bytes32 newVKey) external onlyGovernance {
        if (newVKey == bytes32(0)) revert InvalidVKey();
        _setRouteVKey(route, newVKey);
    }

    /**
     * @notice Revokes an attestation anchor via timelocked governance action.
     */
    function revokeAttestation(bytes32 attestationId) external onlyGovernance {
        Attestation storage record = attestations[attestationId];
        if (!record.exists) revert AttestationNotFound();
        if (record.revoked) revert AttestationAlreadyRevoked();
        record.revoked = true;
        emit AttestationRevoked(attestationId, msg.sender);
    }

    /**
     * @notice Verifies an AFiR, Intel TDX quote, or ZKML SNARK proof on-chain and records
     *         the cryptographically verified inference attestation.
     */
    function recordAttestationWithProof(
        string calldata modelWeightsCid,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external returns (bytes32) {
        if (bytes(modelWeightsCid).length == 0) revert EmptyModelWeightsCid();

        InferencePublicValues memory pv = abi.decode(publicValues, (InferencePublicValues));

        if (pv.workloadId != INFERENCE_CLAIM_WORKLOAD_ID) revert WorkloadIdMismatch();
        if (pv.abiVersion != ZKVM_JOURNAL_ABI_VERSION) revert UnsupportedAbiVersion();
        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.verifyingContract != address(this)) revert InvalidVerifyingContract();
        if (pv.modelWeightsCidHash != keccak256(bytes(modelWeightsCid))) {
            revert ModelWeightsCidMismatch();
        }

        bytes32 vkey = routeVKeys[pv.provenanceRoute];
        if (vkey == bytes32(0)) revert RouteVKeyNotConfigured();

        if (!verifier.verifyProof(vkey, publicValues, proofBytes)) {
            revert InvalidProof();
        }

        uint256 sequence = attestationCount;
        attestationCount = sequence + 1;
        uint256 version = routeVKeyVersion[pv.provenanceRoute];

        bytes32 attestationId = keccak256(
            abi.encode(
                block.chainid,
                address(this),
                pv.inferenceRoot,
                pv.modelWeightsCidHash,
                uint8(pv.provenanceRoute),
                pv.proofDigest,
                pv.measurementDigest,
                pv.proverPubkeyHash,
                sequence
            )
        );

        attestations[attestationId] = Attestation({
            inferenceRoot: pv.inferenceRoot,
            modelWeightsCid: modelWeightsCid,
            provenanceRoute: pv.provenanceRoute,
            proofDigest: pv.proofDigest,
            measurementDigest: pv.measurementDigest,
            proverPubkeyHash: pv.proverPubkeyHash,
            submitter: msg.sender,
            timestamp: block.timestamp,
            vkeyVersion: version,
            cryptographicallyVerified: true,
            exists: true,
            revoked: false
        });

        emit InferenceAttested(
            attestationId,
            pv.inferenceRoot,
            modelWeightsCid,
            pv.provenanceRoute,
            pv.proofDigest,
            pv.measurementDigest,
            pv.proverPubkeyHash,
            msg.sender,
            version,
            block.timestamp
        );

        return attestationId;
    }

    /**
     * @notice Computes the deterministic claim-bound attestation identifier without sequence nonce.
     * @dev Maps `(chainId, verifyingContract, inferenceRoot, modelWeightsCidHash, provenanceRoute,
     *      proofDigest, measurementDigest, proverPubkeyHash)` 1:1 to a unique `attestationId`.
     */
    function computeAttestationId(
        uint256 chainId,
        address verifyingContract,
        bytes32 inferenceRoot,
        bytes32 modelWeightsCidHash,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes32 proverPubkeyHash
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                chainId,
                verifyingContract,
                inferenceRoot,
                modelWeightsCidHash,
                uint8(provenanceRoute),
                proofDigest,
                measurementDigest,
                proverPubkeyHash
            )
        );
    }

    /**
     * @notice Returns true if `attestationId` was cryptographically verified on-chain
     *         via SNARK and has not been revoked by governance.
     */
    function isAttestationVerified(bytes32 attestationId) public view returns (bool) {
        Attestation storage record = attestations[attestationId];
        return record.exists && !record.revoked && record.cryptographicallyVerified;
    }

    /**
     * @notice Backwards-compatible alias for `isAttestationVerified`.
     */
    function verifyAttestation(bytes32 attestationId) external view returns (bool) {
        return isAttestationVerified(attestationId);
    }

    function _setRouteVKey(ProvenanceRoute route, bytes32 newVKey) internal {
        bytes32 previous = routeVKeys[route];
        uint256 nextVersion = routeVKeyVersion[route] + 1;
        routeVKeys[route] = newVKey;
        routeVKeyVersion[route] = nextVersion;
        emit RouteVKeyRotated(route, nextVersion, previous, newVKey);
    }
}
