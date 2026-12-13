// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title IAttestationVerifier
 * @dev Route-specific on-chain verifier interface for AFiR, Intel TDX, and ZKML
 *      inference attestation proofs.
 */
interface IAttestationVerifier {
    function verifyProof(
        bytes32 inferenceRoot,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes calldata proof
    ) external view returns (bool);
}

/**
 * @title InferenceAttestation
 * @dev Gated on-chain registry for anchoring verified inference roots from
 *      OmniNode / SPICE / AFiR / Intel TDX / ZKML verifiers.
 *
 *      Security model:
 *      - Governance administration (`admin`, intended to be a timelocked multisig
 *        or `Governance` contract) uses a two-step timelocked admin transfer
 *        (`proposeAdmin` -> wait `ADMIN_TRANSFER_DELAY` -> `acceptAdmin`).
 *      - Only authorized attesters may record attestations directly via
 *        `recordAttestation`, or authorize a relayer via an EIP-712 typed
 *        signature (`recordAttestationWithSignature`).
 *      - Every attestation must pass on-chain verification by the registered
 *        `IAttestationVerifier` for its `ProvenanceRoute` before being marked
 *        `proofVerified`.
 *      - `isAttestationAnchorActive` checks anchor existence and revocation
 *        ONLY and remains explicitly distinct from `isAttestationProofVerified`.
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
        bool proofVerified;
    }

    /// @dev Timelock delay enforced on two-step admin transfers.
    uint256 public constant ADMIN_TRANSFER_DELAY = 1 days;

    /// @dev secp256k1 half-order bound for EIP-2 low-s signature enforcement.
    uint256 private constant SECP256K1_N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "RecordAttestation(bytes32 inferenceRoot,bytes32 modelWeightsCidHash,uint8 provenanceRoute,bytes32 proofDigest,bytes32 measurementDigest,address attester,uint256 nonce,uint256 deadline)"
    );

    bytes32 public immutable DOMAIN_SEPARATOR;

    address public admin;
    address public pendingAdmin;
    uint256 public adminTransferEta;
    uint256 public attestationCount;

    mapping(address => bool) public authorizedAttesters;
    mapping(address => uint256) public nonces;
    mapping(ProvenanceRoute => IAttestationVerifier) public routeVerifiers;
    mapping(bytes32 => Attestation) public attestations;

    error UnauthorizedAdmin();
    error UnauthorizedPendingAdmin();
    error NoPendingAdmin();
    error AdminTransferTimelockActive();
    error UnauthorizedAttester();
    error ZeroAddress();
    error InvalidVKey();
    error EmptyModelWeightsCid();
    error InvalidChainId();
    error InvalidVerifyingContract();
    error ModelWeightsCidMismatch();
    error RouteVKeyNotConfigured();
    error InvalidProof();
    error AttestationNotFound();
    error AttestationAlreadyRevoked();
    error VerifierNotConfigured();
    error ProofVerificationFailed();

    event AdminTransferProposed(
        address indexed currentAdmin,
        address indexed pendingAdmin,
        uint256 effectiveTimestamp
    );
    event AdminTransferCancelled(address indexed cancelledPendingAdmin);
    event AdminTransferred(address indexed previousAdmin, address indexed newAdmin);
    event RouteVerifierUpdated(
        ProvenanceRoute indexed route,
        address indexed verifier,
        address indexed updatedBy
    );
    event AttesterGranted(address indexed attester, address indexed grantedBy);
    event AttesterRevoked(address indexed attester, address indexed revokedBy);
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

    constructor(
        IZkVerifier _verifier,
        address _governance,
        bytes32 _afirVKey,
        bytes32 _tdxVKey,
        bytes32 _zkmlVKey
    ) {
        if (address(_verifier) == address(0) || _governance == address(0)) revert ZeroAddress();
        if (_afirVKey == bytes32(0) || _tdxVKey == bytes32(0) || _zkmlVKey == bytes32(0)) {
            revert InvalidVKey();
        }

    function proposeAdmin(address newAdmin) external onlyAdmin {
        if (newAdmin == address(0)) revert ZeroAddress();
        pendingAdmin = newAdmin;
        adminTransferEta = block.timestamp + ADMIN_TRANSFER_DELAY;
        emit AdminTransferProposed(admin, newAdmin, adminTransferEta);
    }

    function cancelAdminTransfer() external onlyAdmin {
        if (pendingAdmin == address(0)) revert NoPendingAdmin();
        address cancelled = pendingAdmin;
        pendingAdmin = address(0);
        adminTransferEta = 0;
        emit AdminTransferCancelled(cancelled);
    }

    function acceptAdmin() external {
        if (msg.sender != pendingAdmin) revert UnauthorizedPendingAdmin();
        if (block.timestamp < adminTransferEta) revert AdminTransferTimelockActive();

        address previous = admin;
        admin = pendingAdmin;
        pendingAdmin = address(0);
        adminTransferEta = 0;
        emit AdminTransferred(previous, admin);
    }

    function setRouteVerifier(ProvenanceRoute route, address verifier) external onlyAdmin {
        if (verifier == address(0)) revert ZeroAddress();
        routeVerifiers[route] = IAttestationVerifier(verifier);
        emit RouteVerifierUpdated(route, verifier, msg.sender);
    }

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
     * @notice Record a verified inference attestation anchor as an authorized attester.
     * @param inferenceRoot SPICE Merkle root of the verified inference chain.
     * @param modelWeightsCid Content identifier of the model weights.
     * @param provenanceRoute Proof route (AFiR, Intel TDX, or ZKML).
     * @param proofDigest Digest (e.g. BLAKE3) of the verified receipt, TDX quote, or ZKML proof.
     * @param measurementDigest Enclave measurement digest (e.g. MRTD digest for TDX, or bytes32(0)).
     * @param proof Route-specific proof payload verified on-chain by `routeVerifiers[provenanceRoute]`.
     */
    function recordAttestationWithProof(
        string calldata modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes calldata proof
    ) external onlyAuthorizedAttester returns (bytes32) {
        return _recordAttestation(
            inferenceRoot,
            modelWeightsCid,
            provenanceRoute,
            proofDigest,
            measurementDigest,
            proof,
            msg.sender
        );
    }

    struct Eip712Signature {
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    function _verifyAttestationSignature(
        bytes32 inferenceRoot,
        bytes32 modelWeightsCidHash,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        address attester,
        uint256 currentNonce,
        uint256 deadline,
        Eip712Signature calldata sig
    ) internal view {
        bytes32 structHash = keccak256(
            abi.encode(
                ATTESTATION_TYPEHASH,
                inferenceRoot,
                modelWeightsCidHash,
                uint8(provenanceRoute),
                proofDigest,
                measurementDigest,
                attester,
                currentNonce,
                deadline
            )
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        address recovered = ecrecover(digest, sig.v, sig.r, sig.s);
        if (recovered == address(0) || recovered != attester) {
            revert InvalidSignature();
        }
    }

    /**
     * @notice Record a verified inference attestation anchor using an EIP-712 signature
     *         from an authorized attester, allowing any relayer to submit the transaction.
     */
    function recordAttestationWithSignature(
        bytes32 inferenceRoot,
        string calldata modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes calldata proof,
        address attester,
        uint256 deadline,
        Eip712Signature calldata sig
    ) external returns (bytes32) {
        if (block.timestamp > deadline) revert SignatureExpired();
        if (attester == address(0) || !authorizedAttesters[attester]) {
            revert UnauthorizedAttester();
        }
        if (sig.v != 27 && sig.v != 28) revert InvalidSignature();
        if (uint256(sig.s) > SECP256K1_N_DIV_2) revert InvalidSignature();

        uint256 currentNonce = nonces[attester];
        _verifyAttestationSignature(
            inferenceRoot,
            keccak256(bytes(modelWeightsCid)),
            provenanceRoute,
            proofDigest,
            measurementDigest,
            attester,
            currentNonce,
            deadline,
            sig
        );

        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.verifyingContract != address(this)) revert InvalidVerifyingContract();
        if (pv.modelWeightsCidHash != keccak256(bytes(modelWeightsCid))) {
            revert ModelWeightsCidMismatch();
        }

        return _recordAttestation(
            inferenceRoot,
            modelWeightsCid,
            provenanceRoute,
            proofDigest,
            measurementDigest,
            proof,
            attester
        );
    }

    function _recordAttestation(
        bytes32 inferenceRoot,
        string calldata modelWeightsCid,
        ProvenanceRoute provenanceRoute,
        bytes32 proofDigest,
        bytes32 measurementDigest,
        bytes calldata proof,
        address attester
    ) internal returns (bytes32) {
        if (bytes(modelWeightsCid).length == 0) revert EmptyModelWeightsCid();

        IAttestationVerifier verifier = routeVerifiers[provenanceRoute];
        if (address(verifier) == address(0)) revert VerifierNotConfigured();
        if (!verifier.verifyProof(inferenceRoot, proofDigest, measurementDigest, proof)) {
            revert ProofVerificationFailed();
        }

        uint256 sequence = attestationCount;
        attestationCount = sequence + 1;
        uint256 version = routeVKeyVersion[pv.provenanceRoute];

        bytes32 attestationId = keccak256(
            abi.encode(
                address(this),
                block.chainid,
                inferenceRoot,
                keccak256(bytes(modelWeightsCid)),
                uint8(provenanceRoute),
                proofDigest,
                measurementDigest,
                attester,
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
            revoked: false,
            proofVerified: true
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
     * @notice Returns true if `attestationId` was anchored on-chain and has not been revoked.
     * @dev Anchor existence and revocation check ONLY — explicitly distinct from
     *      cryptographic proof verification (`isAttestationProofVerified`).
     */
    function isAttestationVerified(bytes32 attestationId) public view returns (bool) {
        Attestation storage record = attestations[attestationId];
        return record.exists && !record.revoked && record.cryptographicallyVerified;
    }

    /**
     * @notice Returns true if `attestationId` is active AND passed on-chain route
     *         verifier cryptographic proof validation at recording time.
     */
    function isAttestationProofVerified(bytes32 attestationId) public view returns (bool) {
        Attestation storage record = attestations[attestationId];
        return record.exists && !record.revoked && record.proofVerified;
    }

    /**
     * @notice Backwards-compatible helper returning true only when the attestation
     *         anchor is active and its route proof passed on-chain verification.
     */
    function verifyAttestation(bytes32 attestationId) external view returns (bool) {
        return isAttestationProofVerified(attestationId);
    }
}
