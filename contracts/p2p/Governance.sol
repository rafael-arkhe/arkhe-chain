// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSchemeVerifier} from "../agievm/src/IProofSchemeVerifier.sol";

/**
 * @title Governance
 * @notice Governança BFT criptográfica (OpenCLAW-P2P) e fallback constitucional pós-quântico
 *         I-WG-06 verificados on-chain via roteamento `IProofSchemeVerifier`.
 * @dev Elimina acoplamento imutável a Groth16 BN254:
 *      - Propostas BFT são ratificadas via `ratifyWithProof` usando o `activeBftProofSchemeId`
 *        governado sob timelock (com suporte a migração para esquemas PQ-STARK e revogação
 *        fail-closed de esquemas legados).
 *      - Rotações emergenciais constitucionais (`EmergencySlhDsaRotation`) são ratificadas
 *        exclusivamente via `ratifyEmergencySlhDsaRotation` com verificador PQ-STARK para
 *        quórum `SLH-DSA-SHA2-128s`, proibindo esquemas BN254 e preservando o timelock.
 */
contract Governance {
    enum Status {
        Pending,
        Passed,
        Rejected,
        Executed
    }

    enum ProposalKind {
        Standard,
        Action,
        EpochTransition,
        EmergencySlhDsaRotation
    }

    struct Proposal {
        bytes32 proposalHash;
        string description;
        // Tightly packed metadata slot (25 bytes -> 1 storage slot)
        ProposalKind kind;
        Status status;
        uint64 deadline;
        uint64 eta;
        uint64 ratifiedEpoch;
        // Audit commitment slot
        bytes32 certificateHash;
        // Action / EpochTransition fields
        address target;
        uint64 nextEpoch;
        bytes callData;
        bytes32 nextValidatorSetHash;
        uint256 nextTotalWeight;
    }

    struct BftQuorumPublicValues {
        uint256 chainId;
        address governanceContract;
        bytes32 validatorSetHash;
        uint64 epoch;
        bytes32 proposalId;
        uint64 round;
        bool approve;
        uint256 signedWeight;
        uint256 totalWeight;
        bytes32 certificateHash;
    }

    struct SlhDsaEmergencyRotationPublicValues {
        uint256 chainId;
        address governanceContract;
        bytes32 slhDsaQuorumRoot;
        uint64 currentEpoch;
        uint64 rotationEpoch;
        bytes32 proposalId;
        bytes32 nextValidatorSetHash;
        uint256 nextTotalWeight;
        uint256 signedWeight;
        uint256 totalSlhDsaWeight;
        bytes32 envelopeHash;
    }

    uint256 public constant QUORUM_NUMERATOR = 2;
    uint256 public constant QUORUM_DENOMINATOR = 3;
    uint256 public constant MIN_TIMELOCK_DELAY = 1 hours;

    bytes32 public constant APPROVED_REASON_CODE = keccak256("APPROVED");
    bytes32 public constant PROOF_SCHEME_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");
    bytes32 public constant PROOF_SCHEME_BN254_GROTH16_TEE_V1 =
        keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");
    bytes32 public constant PROOF_SCHEME_PQ_STARK_HASH = keccak256("PROOF_SCHEME_PQ_STARK_HASH");
    bytes32 public constant PROOF_SCHEME_PQ_STARK_SLH_DSA_128S =
        keccak256("PROOF_SCHEME_PQ_STARK_SLH_DSA_128S");

    mapping(bytes32 => IProofSchemeVerifier) public proofSchemeVerifiers;
    mapping(bytes32 => bool) public revokedProofSchemes;
    bytes32 public activeBftProofSchemeId;
    bytes32 public activeSlhDsaProofSchemeId;
    bytes32 public bftProgramVKey;

    bytes32 public slhDsaQuorumRoot;
    bytes32 public slhDsaEmergencyProgramVKey;
    bool public slhDsaStarkVerificationEnabled;

    bytes32 public validatorSetHash;
    uint64 public epoch;
    uint256 public totalValidatorWeight;
    uint256 public timelockDelay;
    uint256 public proposalNonce;

    mapping(bytes32 => Proposal) public proposals;
    mapping(uint64 => bool) public consumedEmergencyRotationEpochs;
    mapping(bytes32 => bool) public consumedEmergencyEnvelopeHashes;
    bytes32 public pendingEmergencyRotationId;

    error ZeroAddress();
    error InvalidVKey();
    error InvalidValidatorSet();
    error InvalidTimelockDelay();
    error InvalidVotingPeriod();
    error ProposalNotFound();
    error ProposalNotPending();
    error ProposalExpired();
    error ProposalNotExpired();
    error ProposalNotPassed();
    error ProposalHasNoAction();
    error TimelockNotElapsed();
    error InvalidChainId();
    error InvalidGovernanceContract();
    error ValidatorSetHashMismatch();
    error StaleOrInvalidEpoch();
    error ProposalIdMismatch();
    error TotalWeightMismatch();
    error InsufficientBftQuorum();
    error InvalidProof();
    error ExecutionFailed();
    error OnlySelf();
    error SlhDsaEmergencyVerificationDisabled();
    error InvalidSlhDsaQuorumRoot();
    error SlhDsaQuorumRootMismatch();
    error InvalidEmergencyProposalKind();
    error EmergencyEnvelopeAlreadyConsumed();
    error EmergencyRotationEpochAlreadyConsumed();
    error EmergencyValidatorSetMismatch();
    error EmergencyRotationPendingTimelock();
    error InvalidProofScheme();
    error ProofSchemeNotRegistered();
    error ProofSchemeRevoked();
    error Bn254SchemeForbiddenForEmergencyRotation();

    event ProposalCreated(
        bytes32 indexed proposalId,
        ProposalKind kind,
        bytes32 indexed proposalHash,
        string description,
        uint256 deadline
    );
    event ProposalRatified(
        bytes32 indexed proposalId,
        Status status,
        uint64 epoch,
        uint64 round,
        uint256 signedWeight,
        bytes32 certificateHash,
        uint256 eta
    );
    event ProposalExecuted(bytes32 indexed proposalId, address indexed target);
    event EpochTransitioned(
        uint64 indexed previousEpoch,
        uint64 indexed newEpoch,
        bytes32 previousValidatorSetHash,
        bytes32 newValidatorSetHash,
        uint256 newTotalWeight
    );
    event BftProgramVKeyUpdated(bytes32 previousVKey, bytes32 newVKey);
    event TimelockDelayUpdated(uint256 previousDelay, uint256 newDelay);
    event SlhDsaEmergencyFallbackConfigured(
        bytes32 slhDsaQuorumRoot,
        bytes32 slhDsaEmergencyProgramVKey,
        bytes32 proofSchemeId,
        address starkVerifier,
        bool starkVerificationEnabled
    );
    event ProofSchemeVerifierRegistered(bytes32 indexed proofSchemeId, address indexed verifier);
    event ProofSchemeRevokedEvent(bytes32 indexed proofSchemeId);
    event ActiveBftProofSchemeUpdated(bytes32 indexed previousSchemeId, bytes32 indexed newSchemeId);
    event EmergencySlhDsaRotationRatified(
        bytes32 indexed proposalId,
        uint64 indexed rotationEpoch,
        bytes32 slhDsaQuorumRoot,
        bytes32 nextValidatorSetHash,
        uint256 nextTotalWeight,
        bytes32 envelopeHash,
        uint256 eta
    );
    event EmergencySlhDsaCommitmentUpdated(
        bytes32 indexed previousRoot,
        bytes32 indexed newRoot,
        uint64 indexed epoch,
        uint256 timestamp
    );

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(
        IProofSchemeVerifier _initialBftVerifier,
        bytes32 _initialBftProofSchemeId,
        bytes32 _bftProgramVKey,
        bytes32 _initialValidatorSetHash,
        uint64 _initialEpoch,
        uint256 _initialTotalWeight,
        uint256 _timelockDelay
    ) {
        if (address(_initialBftVerifier) == address(0)) revert ZeroAddress();
        if (_initialBftProofSchemeId == bytes32(0)) revert InvalidProofScheme();
        if (_bftProgramVKey == bytes32(0)) revert InvalidVKey();
        if (_initialValidatorSetHash == bytes32(0) || _initialTotalWeight == 0) {
            revert InvalidValidatorSet();
        }
        if (_timelockDelay < MIN_TIMELOCK_DELAY) revert InvalidTimelockDelay();

        proofSchemeVerifiers[_initialBftProofSchemeId] = _initialBftVerifier;
        activeBftProofSchemeId = _initialBftProofSchemeId;
        bftProgramVKey = _bftProgramVKey;
        validatorSetHash = _initialValidatorSetHash;
        epoch = _initialEpoch;
        totalValidatorWeight = _initialTotalWeight;
        timelockDelay = _timelockDelay;

        emit ProofSchemeVerifierRegistered(_initialBftProofSchemeId, address(_initialBftVerifier));
        emit ActiveBftProofSchemeUpdated(bytes32(0), _initialBftProofSchemeId);
    }

    /**
     * @notice Indica se o identificador de esquema pertence à família legada BN254.
     */
    function isBn254Scheme(bytes32 proofSchemeId) public pure returns (bool) {
        return proofSchemeId == PROOF_SCHEME_BN254_GROTH16
            || proofSchemeId == PROOF_SCHEME_BN254_GROTH16_TEE_V1;
    }

    /**
     * @notice Returns the minimum validator weight strictly exceeding 2/3 of `totalWeight`.
     */
    function minQuorumWeight(uint256 totalWeight) public pure returns (uint256) {
        return (totalWeight * QUORUM_NUMERATOR) / QUORUM_DENOMINATOR + 1;
    }

    function createProposal(
        bytes32 proposalHash,
        string calldata description,
        uint256 votingPeriod
    ) external returns (bytes32) {
        if (votingPeriod == 0) revert InvalidVotingPeriod();
        return _createProposal(
            proposalHash,
            description,
            ProposalKind.Standard,
            votingPeriod,
            address(0),
            "",
            bytes32(0),
            0,
            0
        );
    }

    function createActionProposal(
        bytes32 proposalHash,
        string calldata description,
        uint256 votingPeriod,
        address target,
        bytes calldata callData
    ) external returns (bytes32) {
        if (votingPeriod == 0) revert InvalidVotingPeriod();
        if (target == address(0) || callData.length == 0) revert ProposalHasNoAction();
        return _createProposal(
            proposalHash,
            description,
            ProposalKind.Action,
            votingPeriod,
            target,
            callData,
            bytes32(0),
            0,
            0
        );
    }

    function createEpochTransitionProposal(
        bytes32 nextValidatorSetHash,
        uint64 nextEpoch,
        uint256 nextTotalWeight,
        string calldata description,
        uint256 votingPeriod
    ) external returns (bytes32) {
        if (votingPeriod == 0) revert InvalidVotingPeriod();
        if (nextValidatorSetHash == bytes32(0) || nextTotalWeight == 0) {
            revert InvalidValidatorSet();
        }
        if (nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();

        bytes32 transitionHash = keccak256(
            abi.encode("ARKHE:EPOCH_TRANSITION:v1", epoch, nextEpoch, nextValidatorSetHash, nextTotalWeight)
        );
        return _createProposal(
            transitionHash,
            description,
            ProposalKind.EpochTransition,
            votingPeriod,
            address(0),
            "",
            nextValidatorSetHash,
            nextEpoch,
            nextTotalWeight
        );
    }

    /**
     * @notice Creates an emergency validator-set rotation proposal under constitutional fallback I-WG-06.
     *         Must be ratified via `ratifyEmergencySlhDsaRotation` and respects the mandatory `timelockDelay`.
     */
    function createEmergencySlhDsaRotationProposal(
        bytes32 nextValidatorSetHash,
        uint64 nextEpoch,
        uint256 nextTotalWeight,
        string calldata description,
        uint256 votingPeriod
    ) external returns (bytes32) {
        if (votingPeriod == 0) revert InvalidVotingPeriod();
        if (nextValidatorSetHash == bytes32(0) || nextTotalWeight == 0) {
            revert InvalidValidatorSet();
        }
        if (nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();

        bytes32 emergencyHash = keccak256(
            abi.encode(
                "ARKHE:SLH_DSA_EMERGENCY_ROTATION:v1",
                epoch,
                nextEpoch,
                nextValidatorSetHash,
                nextTotalWeight
            )
        );
        return _createProposal(
            emergencyHash,
            description,
            ProposalKind.EmergencySlhDsaRotation,
            votingPeriod,
            address(this),
            "",
            nextValidatorSetHash,
            nextEpoch,
            nextTotalWeight
        );
    }

    /**
     * @notice Ratifies a pending emergency validator-set rotation proposal using a ZK/STARK proof
     *         attesting to a > 2/3 SLH-DSA-SHA2-128s constitutional quorum over `slhDsaQuorumRoot`.
     *         Preserves the mandatory `timelockDelay` before execution via `executeEmergencySlhDsaRotation`.
     */
    function ratifyEmergencySlhDsaRotation(
        bytes32 proposalId,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external {
        if (!slhDsaStarkVerificationEnabled) revert SlhDsaEmergencyVerificationDisabled();
        if (slhDsaQuorumRoot == bytes32(0)) revert InvalidSlhDsaQuorumRoot();
        if (slhDsaEmergencyProgramVKey == bytes32(0)) revert InvalidVKey();

        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (p.kind != ProposalKind.EmergencySlhDsaRotation) revert InvalidEmergencyProposalKind();
        if (block.timestamp > p.deadline) revert ProposalExpired();

        SlhDsaEmergencyRotationPublicValues memory pv =
            abi.decode(publicValues, (SlhDsaEmergencyRotationPublicValues));

        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.governanceContract != address(this)) revert InvalidGovernanceContract();
        if (pv.slhDsaQuorumRoot != slhDsaQuorumRoot) revert SlhDsaQuorumRootMismatch();
        if (pv.currentEpoch != epoch || pv.rotationEpoch != p.nextEpoch || pv.rotationEpoch != epoch + 1) {
            revert StaleOrInvalidEpoch();
        }
        if (pv.proposalId != proposalId) revert ProposalIdMismatch();
        if (
            pv.nextValidatorSetHash != p.nextValidatorSetHash ||
            pv.nextTotalWeight != p.nextTotalWeight
        ) {
            revert EmergencyValidatorSetMismatch();
        }
        if (pv.envelopeHash == bytes32(0) || consumedEmergencyEnvelopeHashes[pv.envelopeHash]) {
            revert EmergencyEnvelopeAlreadyConsumed();
        }
        if (consumedEmergencyRotationEpochs[pv.rotationEpoch]) {
            revert EmergencyRotationEpochAlreadyConsumed();
        }
        if (pendingEmergencyRotationId != bytes32(0)) {
            revert EmergencyRotationPendingTimelock();
        }
        if (
            pv.totalSlhDsaWeight == 0 ||
            pv.signedWeight > pv.totalSlhDsaWeight ||
            pv.signedWeight * QUORUM_DENOMINATOR <= pv.totalSlhDsaWeight * QUORUM_NUMERATOR
        ) {
            revert InsufficientBftQuorum();
        }

        bytes32 schemeId = activeSlhDsaProofSchemeId;
        if (schemeId == bytes32(0)) revert InvalidProofScheme();
        if (isBn254Scheme(schemeId)) revert Bn254SchemeForbiddenForEmergencyRotation();
        if (revokedProofSchemes[schemeId]) revert ProofSchemeRevoked();
        IProofSchemeVerifier schemeVerifier = proofSchemeVerifiers[schemeId];
        if (address(schemeVerifier) == address(0)) revert ProofSchemeNotRegistered();

        bytes32[] memory publicInputs = new bytes32[](7);
        publicInputs[0] = slhDsaEmergencyProgramVKey;
        publicInputs[1] = pv.slhDsaQuorumRoot;
        publicInputs[2] = pv.envelopeHash;
        publicInputs[3] = keccak256(
            abi.encode(
                pv.chainId,
                pv.governanceContract,
                pv.currentEpoch,
                pv.rotationEpoch,
                pv.proposalId
            )
        );
        publicInputs[4] = keccak256(abi.encode(pv.nextValidatorSetHash, pv.nextTotalWeight));
        publicInputs[5] = bytes32(pv.signedWeight);
        publicInputs[6] = bytes32(pv.totalSlhDsaWeight);

        (bool valid, bytes32 reasonCode) =
            schemeVerifier.verifyProofEnvelope(schemeId, proofBytes, publicInputs);
        if (!valid || reasonCode != APPROVED_REASON_CODE) {
            revert InvalidProof();
        }

        consumedEmergencyEnvelopeHashes[pv.envelopeHash] = true;
        consumedEmergencyRotationEpochs[pv.rotationEpoch] = true;

        p.ratifiedEpoch = pv.currentEpoch;
        p.certificateHash = pv.envelopeHash;
        p.status = Status.Passed;
        p.eta = uint64(block.timestamp + timelockDelay);
        pendingEmergencyRotationId = proposalId;

        emit EmergencySlhDsaRotationRatified(
            proposalId,
            pv.rotationEpoch,
            pv.slhDsaQuorumRoot,
            pv.nextValidatorSetHash,
            pv.nextTotalWeight,
            pv.envelopeHash,
            p.eta
        );
    }

    /**
     * @notice Executes a ratified emergency SLH-DSA validator-set rotation after `timelockDelay` elapses.
     */
    function executeEmergencySlhDsaRotation(bytes32 proposalId) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Passed) revert ProposalNotPassed();
        if (p.kind != ProposalKind.EmergencySlhDsaRotation) revert InvalidEmergencyProposalKind();
        if (p.eta == 0 || block.timestamp < p.eta) revert TimelockNotElapsed();
        if (p.nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();

        uint64 previousEpoch = epoch;
        bytes32 previousHash = validatorSetHash;
        epoch = p.nextEpoch;
        validatorSetHash = p.nextValidatorSetHash;
        totalValidatorWeight = p.nextTotalWeight;
        p.status = Status.Executed;
        if (pendingEmergencyRotationId == proposalId) {
            pendingEmergencyRotationId = bytes32(0);
        }

        emit EpochTransitioned(
            previousEpoch,
            epoch,
            previousHash,
            validatorSetHash,
            totalValidatorWeight
        );
        emit ProposalExecuted(proposalId, address(this));
    }

    /**
     * @notice Ratifies a pending proposal using a SNARK proving an OpenCLAW BFT quorum certificate
     *         over the active `validatorSetHash` and `epoch` with > 2/3 validator weight.
     */
    function ratifyWithProof(
        bytes32 proposalId,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (p.kind == ProposalKind.EmergencySlhDsaRotation) revert InvalidEmergencyProposalKind();
        if (block.timestamp > p.deadline) revert ProposalExpired();

        BftQuorumPublicValues memory pv = abi.decode(publicValues, (BftQuorumPublicValues));

        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.governanceContract != address(this)) revert InvalidGovernanceContract();
        if (pv.validatorSetHash != validatorSetHash) revert ValidatorSetHashMismatch();
        if (pv.epoch != epoch) revert StaleOrInvalidEpoch();
        if (pv.proposalId != proposalId) revert ProposalIdMismatch();
        if (pv.totalWeight != totalValidatorWeight) revert TotalWeightMismatch();

        // Enforce strict > 2/3 BFT quorum weight and upper bound <= totalValidatorWeight.
        if (
            pv.signedWeight > totalValidatorWeight ||
            pv.signedWeight * QUORUM_DENOMINATOR <= totalValidatorWeight * QUORUM_NUMERATOR
        ) {
            revert InsufficientBftQuorum();
        }

        bytes32 schemeId = activeBftProofSchemeId;
        if (schemeId == bytes32(0)) revert InvalidProofScheme();
        if (revokedProofSchemes[schemeId]) revert ProofSchemeRevoked();
        IProofSchemeVerifier schemeVerifier = proofSchemeVerifiers[schemeId];
        if (address(schemeVerifier) == address(0)) revert ProofSchemeNotRegistered();

        bytes32[] memory publicInputs = new bytes32[](2);
        publicInputs[0] = bftProgramVKey;
        publicInputs[1] = sha256(publicValues);
        bytes memory proofEnvelope = abi.encode(publicValues, proofBytes);

        (bool valid, bytes32 reasonCode) =
            schemeVerifier.verifyProofEnvelope(schemeId, proofEnvelope, publicInputs);
        if (!valid || reasonCode != APPROVED_REASON_CODE) {
            revert InvalidProof();
        }

        p.ratifiedEpoch = pv.epoch;
        p.certificateHash = pv.certificateHash;

        if (pv.approve) {
            p.status = Status.Passed;
            if (p.kind == ProposalKind.Action) {
                p.eta = uint64(block.timestamp + timelockDelay);
            } else if (p.kind == ProposalKind.EpochTransition) {
                if (pendingEmergencyRotationId != bytes32(0)) {
                    revert EmergencyRotationPendingTimelock();
                }
                if (p.nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();
                uint64 previousEpoch = epoch;
                bytes32 previousHash = validatorSetHash;
                epoch = p.nextEpoch;
                validatorSetHash = p.nextValidatorSetHash;
                totalValidatorWeight = p.nextTotalWeight;
                p.status = Status.Executed;
                emit EpochTransitioned(
                    previousEpoch,
                    epoch,
                    previousHash,
                    validatorSetHash,
                    totalValidatorWeight
                );
            }
        } else {
            p.status = Status.Rejected;
        }

        emit ProposalRatified(
            proposalId,
            p.status,
            pv.epoch,
            pv.round,
            pv.signedWeight,
            pv.certificateHash,
            p.eta
        );
    }

    /**
     * @notice Executes a ratified Action proposal after its mandatory timelock delay has elapsed.
     */
    function executeProposal(bytes32 proposalId) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Passed) revert ProposalNotPassed();
        if (p.kind != ProposalKind.Action || p.target == address(0)) {
            revert ProposalHasNoAction();
        }
        if (block.timestamp < p.eta) revert TimelockNotElapsed();

        p.status = Status.Executed;
        (bool ok,) = p.target.call(p.callData);
        if (!ok) revert ExecutionFailed();

        emit ProposalExecuted(proposalId, p.target);
    }

    /**
     * @notice Marks an expired pending proposal as Rejected.
     */
    function expireProposal(bytes32 proposalId) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (block.timestamp <= p.deadline) revert ProposalNotExpired();

        p.status = Status.Rejected;
        emit ProposalRatified(proposalId, Status.Rejected, epoch, 0, 0, bytes32(0), 0);
    }

    /**
     * @notice Updates the BFT guest program verification key via timelocked self-governance.
     */
    function updateBftProgramVKey(bytes32 newVKey) external onlySelf {
        if (newVKey == bytes32(0)) revert InvalidVKey();
        bytes32 previous = bftProgramVKey;
        bftProgramVKey = newVKey;
        emit BftProgramVKeyUpdated(previous, newVKey);
    }

    /**
     * @notice Updates the governance timelock delay (>= MIN_TIMELOCK_DELAY) via self-governance.
     */
    function updateTimelockDelay(uint256 newDelay) external onlySelf {
        if (newDelay < MIN_TIMELOCK_DELAY) revert InvalidTimelockDelay();
        uint256 previous = timelockDelay;
        timelockDelay = newDelay;
        emit TimelockDelayUpdated(previous, newDelay);
    }

    /**
     * @notice Registra ou atualiza o verificador `IProofSchemeVerifier` para um `proofSchemeId`
     *         via autogovernança com timelock (`onlySelf`).
     */
    function registerProofSchemeVerifier(bytes32 proofSchemeId, IProofSchemeVerifier newVerifier)
        external
        onlySelf
    {
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        if (revokedProofSchemes[proofSchemeId]) revert ProofSchemeRevoked();
        if (address(newVerifier) == address(0) || address(newVerifier).code.length == 0) {
            revert ZeroAddress();
        }
        proofSchemeVerifiers[proofSchemeId] = newVerifier;
        emit ProofSchemeVerifierRegistered(proofSchemeId, address(newVerifier));
    }

    /**
     * @notice Revoga definitivamente um `proofSchemeId` em modo fail-closed (`onlySelf`).
     */
    function revokeProofScheme(bytes32 proofSchemeId) external onlySelf {
        if (proofSchemeId == bytes32(0)) revert InvalidProofScheme();
        revokedProofSchemes[proofSchemeId] = true;
        delete proofSchemeVerifiers[proofSchemeId];
        emit ProofSchemeRevokedEvent(proofSchemeId);
    }

    /**
     * @notice Promove um `proofSchemeId` registrado e não revogado como esquema ativo da
     *         ratificação BFT padrão (`onlySelf`).
     */
    function setActiveBftProofScheme(bytes32 newProofSchemeId) external onlySelf {
        if (newProofSchemeId == bytes32(0)) revert InvalidProofScheme();
        if (revokedProofSchemes[newProofSchemeId]) revert ProofSchemeRevoked();
        if (address(proofSchemeVerifiers[newProofSchemeId]) == address(0)) {
            revert ProofSchemeNotRegistered();
        }
        bytes32 previous = activeBftProofSchemeId;
        activeBftProofSchemeId = newProofSchemeId;
        emit ActiveBftProofSchemeUpdated(previous, newProofSchemeId);
    }

    /**
     * @notice Configura a raiz de quórum SLH-DSA-SHA2-128s, a chave de verificação do programa
     *         STARK, o `proofSchemeId` pós-quântico (rejeitando BN254) e o verificador associado
     *         via autogovernança com timelock (`onlySelf`).
     */
    function configureSlhDsaEmergencyFallback(
        bytes32 newQuorumRoot,
        bytes32 newProgramVKey,
        bytes32 newProofSchemeId,
        IProofSchemeVerifier starkVerifier,
        bool enableStarkVerification
    ) external onlySelf {
        if (isBn254Scheme(newProofSchemeId)) {
            revert Bn254SchemeForbiddenForEmergencyRotation();
        }
        if (newProofSchemeId != bytes32(0) && revokedProofSchemes[newProofSchemeId]) {
            revert ProofSchemeRevoked();
        }
        if (address(starkVerifier) != address(0)) {
            if (newProofSchemeId == bytes32(0)) revert InvalidProofScheme();
            if (address(starkVerifier).code.length == 0) revert ZeroAddress();
            proofSchemeVerifiers[newProofSchemeId] = starkVerifier;
            emit ProofSchemeVerifierRegistered(newProofSchemeId, address(starkVerifier));
        }
        if (enableStarkVerification) {
            if (newQuorumRoot == bytes32(0)) revert InvalidSlhDsaQuorumRoot();
            if (newProgramVKey == bytes32(0)) revert InvalidVKey();
            if (newProofSchemeId == bytes32(0)) revert InvalidProofScheme();
            if (address(proofSchemeVerifiers[newProofSchemeId]) == address(0)) {
                revert ProofSchemeNotRegistered();
            }
        }
        slhDsaQuorumRoot = newQuorumRoot;
        slhDsaEmergencyProgramVKey = newProgramVKey;
        activeSlhDsaProofSchemeId = newProofSchemeId;
        slhDsaStarkVerificationEnabled = enableStarkVerification;
        emit SlhDsaEmergencyFallbackConfigured(
            newQuorumRoot,
            newProgramVKey,
            newProofSchemeId,
            address(proofSchemeVerifiers[newProofSchemeId]),
            enableStarkVerification
        );
    }

    /**
     * @notice Anchors the Phase 1 emergency SLH-DSA-SHA2-128s quorum root commitment (I-WG-06)
     *         via ratified, timelocked self-governance (`onlySelf`).
     * @dev Off-chain L4 verification validates SLH-DSA-SHA2-128s envelopes via `arkhe-pqc-core`
     *      and commits the 32-byte digest here; on-chain PQ-STARK verification is deferred to Phase 2.
     */
    function setEmergencySlhDsaQuorumRoot(bytes32 newSlhDsaQuorumRoot) external onlySelf {
        if (newSlhDsaQuorumRoot == bytes32(0)) revert InvalidSlhDsaQuorumRoot();
        bytes32 previous = slhDsaQuorumRoot;
        slhDsaQuorumRoot = newSlhDsaQuorumRoot;
        emit EmergencySlhDsaCommitmentUpdated(previous, newSlhDsaQuorumRoot, epoch, block.timestamp);
    }

    function _createProposal(
        bytes32 proposalHash,
        string calldata description,
        ProposalKind kind,
        uint256 votingPeriod,
        address target,
        bytes memory callData,
        bytes32 nextValidatorSetHash,
        uint64 nextEpoch,
        uint256 nextTotalWeight
    ) internal returns (bytes32) {
        uint256 nonce = ++proposalNonce;
        bytes32 proposalId = keccak256(
            abi.encode(block.chainid, address(this), proposalHash, msg.sender, nonce)
        );
        uint256 deadline = block.timestamp + votingPeriod;

        proposals[proposalId] = Proposal({
            proposalHash: proposalHash,
            description: description,
            kind: kind,
            status: Status.Pending,
            deadline: uint64(deadline),
            eta: 0,
            ratifiedEpoch: 0,
            certificateHash: bytes32(0),
            target: target,
            nextEpoch: nextEpoch,
            callData: callData,
            nextValidatorSetHash: nextValidatorSetHash,
            nextTotalWeight: nextTotalWeight
        });

        emit ProposalCreated(proposalId, kind, proposalHash, description, deadline);
        return proposalId;
    }
}
