// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSchemeVerifier} from "@agievm/IProofSchemeVerifier.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title Governance
 * @notice Cryptographic BFT governance ratification (OpenCLAW-P2P) verified on-chain via SNARK.
 * @dev Eliminates Sybil 1-address-1-vote and caller-supplied quorumThreshold bypasses:
 *      - Proposals are ratified exclusively via `ratifyWithProof`, which checks a SNARK proof
 *        attesting to an OpenCLAW Ed25519 QuorumCertificate over the committed `validatorSetHash`
 *        and `epoch` with strictly > 2/3 validator weight.
 *      - `validatorSetHash`, `epoch`, and `totalValidatorWeight` are updated only via ratified
 *        epoch-transition proposals.
 *      - Action proposals (such as verifier `vkey` upgrades) are executed only after a mandatory
 *        timelock delay following ratification.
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
        bytes32 workloadId;
        uint64 abiVersion;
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

    uint64 public constant ZKVM_JOURNAL_ABI_VERSION = 1;
    bytes32 public constant BFT_QUORUM_WORKLOAD_ID =
        0xe40a15c6aa57a75d361a5f755c7ea47832262e6475917c54497009e4797d29d5;
    uint256 public constant QUORUM_NUMERATOR = 2;
    uint256 public constant QUORUM_DENOMINATOR = 3;
    uint256 public constant MIN_TIMELOCK_DELAY = 1 hours;
    bytes32 public constant PROOF_SCHEME_SLH_DSA_EMERGENCY_STARK =
        keccak256("ARKHE_PROOF_SCHEME_SLH_DSA_EMERGENCY_STARK_V1");
    bytes32 public constant PROOF_SCHEME_PQ_STARK_HASH = ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH;

    IZkVerifier public immutable verifier;
    bytes32 public bftProgramVKey;

    IProofSchemeVerifier public slhDsaVerifier;
    bytes32 public slhDsaQuorumRoot;
    bytes32 public slhDsaEmergencyProgramVKey;
    bool public slhDsaStarkVerificationEnabled;
    bytes32 public pendingEmergencyProposalId;

    bytes32 public validatorSetHash;
    uint64 public epoch;
    uint256 public totalValidatorWeight;
    uint256 public timelockDelay;
    uint256 public proposalNonce;

    mapping(bytes32 => Proposal) public proposals;
    mapping(uint64 => bool) public consumedEmergencyRotationEpochs;
    mapping(bytes32 => bool) public consumedEmergencyEnvelopeHashes;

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
    error WorkloadIdMismatch();
    error UnsupportedAbiVersion();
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
    error InvalidSlhDsaVerifier();
    error EmergencyRotationPendingTimelock();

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
        address indexed slhDsaVerifier,
        bytes32 slhDsaQuorumRoot,
        bytes32 slhDsaEmergencyProgramVKey,
        bool starkVerificationEnabled
    );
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
        bytes32 indexed previousRoot, bytes32 indexed newRoot, uint64 indexed epoch, uint256 timestamp
    );

    modifier onlySelf() {
        if (msg.sender != address(this)) revert OnlySelf();
        _;
    }

    constructor(
        IZkVerifier _verifier,
        bytes32 _bftProgramVKey,
        bytes32 _initialValidatorSetHash,
        uint64 _initialEpoch,
        uint256 _initialTotalWeight,
        uint256 _timelockDelay
    ) {
        if (address(_verifier) == address(0)) revert ZeroAddress();
        if (_bftProgramVKey == bytes32(0)) revert InvalidVKey();
        if (_initialValidatorSetHash == bytes32(0) || _initialTotalWeight == 0) {
            revert InvalidValidatorSet();
        }
        if (_timelockDelay < MIN_TIMELOCK_DELAY) revert InvalidTimelockDelay();

        verifier = _verifier;
        bftProgramVKey = _bftProgramVKey;
        validatorSetHash = _initialValidatorSetHash;
        epoch = _initialEpoch;
        totalValidatorWeight = _initialTotalWeight;
        timelockDelay = _timelockDelay;
    }

    /**
     * @notice Returns the minimum validator weight strictly exceeding 2/3 of `totalWeight`.
     */
    function minQuorumWeight(uint256 totalWeight) public pure returns (uint256) {
        return (totalWeight * QUORUM_NUMERATOR) / QUORUM_DENOMINATOR + 1;
    }

    /**
     * @notice Deriva as 2 entradas públicas canônicas (`[contextDigest, envelopeHash]`) para verificação
     *         PQ-STARK (`ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH`) da rotação emergencial SLH-DSA-SHA2-128s,
     *         vinculando por domínio `PROOF_SCHEME_SLH_DSA_EMERGENCY_STARK`, `programVKey` e `publicValuesHash`
     *         no índice `0` e `envelopeHash` no índice `1`.
     */
    function computeSlhDsaEmergencyPublicInputs(bytes32 programVKey, bytes32 publicValuesHash, bytes32 envelopeHash)
        public
        pure
        returns (bytes32[] memory publicInputs)
    {
        publicInputs = new bytes32[](2);
        publicInputs[0] = keccak256(abi.encode(PROOF_SCHEME_SLH_DSA_EMERGENCY_STARK, programVKey, publicValuesHash));
        publicInputs[1] = envelopeHash;
    }

    function createProposal(bytes32 proposalHash, string calldata description, uint256 votingPeriod)
        external
        returns (bytes32)
    {
        if (votingPeriod == 0) revert InvalidVotingPeriod();
        return _createProposal(
            proposalHash, description, ProposalKind.Standard, votingPeriod, address(0), "", bytes32(0), 0, 0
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
            proposalHash, description, ProposalKind.Action, votingPeriod, target, callData, bytes32(0), 0, 0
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

        bytes32 transitionHash =
            keccak256(abi.encode("ARKHE:EPOCH_TRANSITION:v1", epoch, nextEpoch, nextValidatorSetHash, nextTotalWeight));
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
            abi.encode("ARKHE:SLH_DSA_EMERGENCY_ROTATION:v1", epoch, nextEpoch, nextValidatorSetHash, nextTotalWeight)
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
    function ratifyEmergencySlhDsaRotation(bytes32 proposalId, bytes calldata publicValues, bytes calldata proofBytes)
        external
    {
        if (!slhDsaStarkVerificationEnabled) revert SlhDsaEmergencyVerificationDisabled();
        if (address(slhDsaVerifier) == address(0)) revert InvalidSlhDsaVerifier();
        if (slhDsaQuorumRoot == bytes32(0)) revert InvalidSlhDsaQuorumRoot();
        if (slhDsaEmergencyProgramVKey == bytes32(0)) revert InvalidVKey();

        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (p.kind != ProposalKind.EmergencySlhDsaRotation) revert InvalidEmergencyProposalKind();
        if (block.timestamp > p.deadline) revert ProposalExpired();

        SlhDsaEmergencyRotationPublicValues memory pv = abi.decode(publicValues, (SlhDsaEmergencyRotationPublicValues));
        bytes32 publicValuesHash = keccak256(publicValues);

        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.governanceContract != address(this)) revert InvalidGovernanceContract();
        if (pv.slhDsaQuorumRoot != slhDsaQuorumRoot) revert SlhDsaQuorumRootMismatch();
        if (pv.currentEpoch != epoch || pv.rotationEpoch != p.nextEpoch || pv.rotationEpoch != epoch + 1) {
            revert StaleOrInvalidEpoch();
        }
        if (pv.proposalId != proposalId) revert ProposalIdMismatch();
        if (pv.nextValidatorSetHash != p.nextValidatorSetHash || pv.nextTotalWeight != p.nextTotalWeight) {
            revert EmergencyValidatorSetMismatch();
        }
        if (pv.envelopeHash == bytes32(0) || consumedEmergencyEnvelopeHashes[pv.envelopeHash]) {
            revert EmergencyEnvelopeAlreadyConsumed();
        }
        if (consumedEmergencyRotationEpochs[pv.rotationEpoch]) {
            revert EmergencyRotationEpochAlreadyConsumed();
        }
        if (
            pv.totalSlhDsaWeight == 0 || pv.signedWeight > pv.totalSlhDsaWeight
                || pv.signedWeight * QUORUM_DENOMINATOR <= pv.totalSlhDsaWeight * QUORUM_NUMERATOR
        ) {
            revert InsufficientBftQuorum();
        }

        _verifySlhDsaEmergencyProof(publicValuesHash, proofBytes, pv.envelopeHash);

        consumedEmergencyEnvelopeHashes[pv.envelopeHash] = true;
        consumedEmergencyRotationEpochs[pv.rotationEpoch] = true;

        p.ratifiedEpoch = pv.currentEpoch;
        p.certificateHash = pv.envelopeHash;
        p.status = Status.Passed;
        p.eta = uint64(block.timestamp + timelockDelay);
        pendingEmergencyProposalId = proposalId;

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
        if (pendingEmergencyProposalId == proposalId) {
            pendingEmergencyProposalId = bytes32(0);
        }

        emit EpochTransitioned(previousEpoch, epoch, previousHash, validatorSetHash, totalValidatorWeight);
        emit ProposalExecuted(proposalId, address(this));
    }

    /**
     * @notice Ratifies a pending proposal using a SNARK proving an OpenCLAW BFT quorum certificate
     *         over the active `validatorSetHash` and `epoch` with > 2/3 validator weight.
     */
    function ratifyWithProof(bytes32 proposalId, bytes calldata publicValues, bytes calldata proofBytes) external {
        Proposal storage p = proposals[proposalId];
        if (p.deadline == 0) revert ProposalNotFound();
        if (p.status != Status.Pending) revert ProposalNotPending();
        if (p.kind == ProposalKind.EmergencySlhDsaRotation) revert InvalidEmergencyProposalKind();
        if (block.timestamp > p.deadline) revert ProposalExpired();

        BftQuorumPublicValues memory pv = abi.decode(publicValues, (BftQuorumPublicValues));

        if (pv.workloadId != BFT_QUORUM_WORKLOAD_ID) revert WorkloadIdMismatch();
        if (pv.abiVersion != ZKVM_JOURNAL_ABI_VERSION) revert UnsupportedAbiVersion();
        if (pv.chainId != block.chainid) revert InvalidChainId();
        if (pv.governanceContract != address(this)) revert InvalidGovernanceContract();
        if (pv.validatorSetHash != validatorSetHash) revert ValidatorSetHashMismatch();
        if (pv.epoch != epoch) revert StaleOrInvalidEpoch();
        if (pv.proposalId != proposalId) revert ProposalIdMismatch();
        if (pv.totalWeight != totalValidatorWeight) revert TotalWeightMismatch();

        // Enforce strict > 2/3 BFT quorum weight and upper bound <= totalValidatorWeight.
        if (
            pv.signedWeight > totalValidatorWeight
                || pv.signedWeight * QUORUM_DENOMINATOR <= totalValidatorWeight * QUORUM_NUMERATOR
        ) {
            revert InsufficientBftQuorum();
        }

        if (!verifier.verifyProof(bftProgramVKey, publicValues, proofBytes)) {
            revert InvalidProof();
        }

        p.ratifiedEpoch = pv.epoch;
        p.certificateHash = pv.certificateHash;

        if (pv.approve) {
            p.status = Status.Passed;
            if (p.kind == ProposalKind.Action) {
                p.eta = uint64(block.timestamp + timelockDelay);
            } else if (p.kind == ProposalKind.EpochTransition) {
                if (pendingEmergencyProposalId != bytes32(0)) {
                    if (proposals[pendingEmergencyProposalId].status == Status.Passed) {
                        revert EmergencyRotationPendingTimelock();
                    }
                }
                if (p.nextEpoch != epoch + 1) revert StaleOrInvalidEpoch();
                uint64 previousEpoch = epoch;
                bytes32 previousHash = validatorSetHash;
                epoch = p.nextEpoch;
                validatorSetHash = p.nextValidatorSetHash;
                totalValidatorWeight = p.nextTotalWeight;
                p.status = Status.Executed;
                emit EpochTransitioned(previousEpoch, epoch, previousHash, validatorSetHash, totalValidatorWeight);
            }
        } else {
            p.status = Status.Rejected;
        }

        emit ProposalRatified(proposalId, p.status, pv.epoch, pv.round, pv.signedWeight, pv.certificateHash, p.eta);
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
     * @notice Configura o verificador plugável `IProofSchemeVerifier`, a raiz de quórum SLH-DSA,
     *         a chave de verificação STARK e a flag de ativação via governança com timelock (`onlySelf`).
     *         Permanece desabilitado por padrão (`fail-closed`) até existir verificador PQ-STARK
     *         auditado para SLH-DSA-SHA2-128s.
     */
    function configureSlhDsaEmergencyFallback(
        IProofSchemeVerifier newSlhDsaVerifier,
        bytes32 newQuorumRoot,
        bytes32 newProgramVKey,
        bool enableStarkVerification
    ) external onlySelf {
        if (enableStarkVerification) {
            if (address(newSlhDsaVerifier) == address(0) || address(newSlhDsaVerifier).code.length == 0) {
                revert InvalidSlhDsaVerifier();
            }
            if (newQuorumRoot == bytes32(0)) revert InvalidSlhDsaQuorumRoot();
            if (newProgramVKey == bytes32(0)) revert InvalidVKey();
        }
        slhDsaVerifier = newSlhDsaVerifier;
        slhDsaQuorumRoot = newQuorumRoot;
        slhDsaEmergencyProgramVKey = newProgramVKey;
        slhDsaStarkVerificationEnabled = enableStarkVerification;
        emit SlhDsaEmergencyFallbackConfigured(
            address(newSlhDsaVerifier), newQuorumRoot, newProgramVKey, enableStarkVerification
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

    function _verifySlhDsaEmergencyProof(bytes32 publicValuesHash, bytes calldata proofBytes, bytes32 envelopeHash)
        internal
        view
    {
        bytes32[] memory publicInputs = new bytes32[](3);
        publicInputs[0] = slhDsaEmergencyProgramVKey;
        publicInputs[1] = publicValuesHash;
        publicInputs[2] = envelopeHash;

        (bool valid,) =
            slhDsaVerifier.verifyProofEnvelope(PROOF_SCHEME_SLH_DSA_EMERGENCY_STARK, proofBytes, publicInputs);
        if (!valid) {
            revert InvalidProof();
        }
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
        bytes32 proposalId = keccak256(abi.encode(block.chainid, address(this), proposalHash, msg.sender, nonce));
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
