// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IGuardianHierarchy} from "../../src/IGuardianHierarchy.sol";
import {ISafetyPlane, ISafetyPlaneV2} from "../../src/ISafetyPlane.sol";
import {ISeamS7} from "../../src/ISeamS7.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title SafetyPlaneStub
/// @notice Stub exclusivo de testes do plano de segurança do AGIEVM (Stage 0 + L7 HOLD).
/// @dev Aprova ações por padrão; expõe controles restritos ao deployer para simular vetos e `HOLD` em testes.
contract SafetyPlaneStub is ISafetyPlaneV2 {
    error Unauthorized();
    error ZeroAddress();
    error InvalidVetoSignature();
    error SignedVetoIrreversible(bytes32 proposalHash);
    error NonMonotonicPolicyEpoch(uint64 providedEpochId, uint64 currentEpochId);
    error EffectiveMaxGasUnavailable();

    event VetoAllUpdated(bool vetoed);
    event ProposalVetoUpdated(bytes32 indexed proposalHash, bool vetoed);
    event ModelVetoUpdated(bytes32 indexed modelId, bool vetoed);
    event AuthorizedAttendantUpdated(address indexed attendant, bool allowed);

    /// @notice Declaração explícita de que este contrato é um stub do Stage 0.
    bool public constant IS_STAGE0_STUB = true;

    address public immutable deployer;
    bool public vetoAll;
    mapping(bytes32 => bool) public vetoedProposal;
    mapping(bytes32 => bool) public vetoedModel;
    mapping(bytes32 => bool) public permanentSafetyVeto;
    mapping(bytes32 => SignedSafetyVeto) private _signedSafetyVetos;
    mapping(bytes32 => ProposalHoldState) private _proposalHoldState;
    mapping(address => bool) public authorizedAttendants;
    AtomicPolicyEpoch private _currentPolicyEpoch;
    uint256 public stubMaxGas = 1_500_000;
    bool public revertEffectiveMaxGas;
    uint256 public override defaultWindowGasBudget;
    mapping(bytes32 => uint256) public lastRecordedGas;

    constructor() {
        deployer = msg.sender;
    }

    modifier onlyDeployer() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    /// @inheritdoc IGuardianHierarchy
    function getGuardianRole(address account) external view override returns (GuardianRole) {
        return account == deployer ? GuardianRole.WARDEN : GuardianRole.NONE;
    }

    /// @inheritdoc IGuardianHierarchy
    function getGuardianAi(GuardianRole) external pure override returns (address) {
        return address(0);
    }

    /// @inheritdoc IGuardianHierarchy
    function getWardenTriumvirate() external view override returns (address[3] memory) {
        return [deployer, address(0), address(0)];
    }

    /// @inheritdoc IGuardianHierarchy
    function isWarden(address account) external view override returns (bool) {
        return account == deployer;
    }

    /// @inheritdoc IGuardianHierarchy
    function isGuardianOrWarden(address account) external view override returns (bool) {
        return account == deployer;
    }

    /// @inheritdoc IGuardianHierarchy
    function canPerformContainment(address account, ContainmentDomain) external view override returns (bool) {
        return account == deployer;
    }

    /// @inheritdoc IGuardianHierarchy
    function getProposalHoldState(bytes32 proposalHash) external view override returns (ProposalHoldState) {
        return _proposalHoldState[proposalHash];
    }

    /// @inheritdoc IGuardianHierarchy
    function computeRecoveryActionHash(bytes32 actionType, bytes32 targetId, uint256 nonce)
        external
        view
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode("WARDEN_RECOVERY_ACTION", block.chainid, address(this), actionType, targetId, nonce)
        );
    }

    /// @inheritdoc IGuardianHierarchy
    function computeRecoveryProofDigest(bytes32 envelopeDigest, bytes32 recoveryEvidenceDigest, uint64 measuredAt)
        public
        view
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                "ENVELOPE_RECOVERY_PROOF",
                block.chainid,
                address(this),
                uint64(0),
                envelopeDigest,
                recoveryEvidenceDigest,
                measuredAt
            )
        );
    }

    /// @inheritdoc IGuardianHierarchy
    function verifyRecoveryProof(EnvelopeRecoveryProof calldata proof) public view override returns (bool) {
        if (
            proof.envelopeDigest == bytes32(0) || proof.recoveryEvidenceDigest == bytes32(0) || proof.measuredAt == 0
                || proof.signature.length == 0 || proof.pubkey.length == 0 || proof.signatureScheme == bytes32(0)
        ) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (uint256(proof.measuredAt) > block.timestamp + 30) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp > uint256(proof.measuredAt) + 1 hours) {
            return false;
        }
        return true;
    }

    /// @inheritdoc IGuardianHierarchy
    function tripCircuitBreaker() external override onlyDeployer {
        vetoAll = true;
        emit VetoAllUpdated(true);
    }

    /// @inheritdoc IGuardianHierarchy
    function pauseModel(bytes32 modelId) external override onlyDeployer {
        vetoedModel[modelId] = true;
        emit ModelVetoUpdated(modelId, true);
    }

    /// @inheritdoc IGuardianHierarchy
    function placeProposalHold(bytes32 proposalHash, bytes32 reasonCode) external override onlyDeployer {
        if (permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_HOLD : reasonCode;
        _proposalHoldState[proposalHash] = ProposalHoldState.HELD;
        emit ProposalHoldPlaced(proposalHash, msg.sender, GuardianRole.WARDEN, effectiveReason);
    }

    /// @inheritdoc IGuardianHierarchy
    function approveRecoveryAction(bytes32 actionHash) external override onlyDeployer {
        emit TriumvirateApprovalRecorded(actionHash, msg.sender, 1, uint64(block.timestamp + 1 days));
    }

    /// @inheritdoc IGuardianHierarchy
    function disarmCircuitBreaker(EnvelopeRecoveryProof calldata proof) external override onlyDeployer {
        if (!verifyRecoveryProof(proof)) revert InvalidRecoveryProof();
        vetoAll = false;
        emit VetoAllUpdated(false);
        emit EnvelopeRecoveryExecuted(
            keccak256("DISARM_CIRCUIT_BREAKER"),
            bytes32(0),
            bytes32(0),
            msg.sender,
            proof.envelopeDigest,
            proof.recoveryEvidenceDigest,
            proof.measuredAt
        );
    }

    /// @inheritdoc IGuardianHierarchy
    function unpauseModel(bytes32 modelId, EnvelopeRecoveryProof calldata proof) external override onlyDeployer {
        if (!verifyRecoveryProof(proof)) revert InvalidRecoveryProof();
        vetoedModel[modelId] = false;
        emit ModelVetoUpdated(modelId, false);
        emit EnvelopeRecoveryExecuted(
            keccak256("UNPAUSE_MODEL"),
            modelId,
            bytes32(0),
            msg.sender,
            proof.envelopeDigest,
            proof.recoveryEvidenceDigest,
            proof.measuredAt
        );
    }

    /// @inheritdoc IGuardianHierarchy
    function releaseProposalHold(bytes32 proposalHash, EnvelopeRecoveryProof calldata proof)
        external
        override
        onlyDeployer
    {
        if (permanentSafetyVeto[proposalHash] || _proposalHoldState[proposalHash] == ProposalHoldState.ESCALATED_VETO) {
            revert SignedVetoIrreversible(proposalHash);
        }
        if (!verifyRecoveryProof(proof)) revert InvalidRecoveryProof();
        _proposalHoldState[proposalHash] = ProposalHoldState.RELEASED;
        emit ProposalHoldReleased(
            proposalHash, bytes32(0), msg.sender, proof.envelopeDigest, proof.recoveryEvidenceDigest
        );
        emit EnvelopeRecoveryExecuted(
            keccak256("RELEASE_HOLD"),
            proposalHash,
            bytes32(0),
            msg.sender,
            proof.envelopeDigest,
            proof.recoveryEvidenceDigest,
            proof.measuredAt
        );
    }

    /// @inheritdoc IGuardianHierarchy
    function rotateWarden(uint8, address) external override onlyDeployer {}

    /// @inheritdoc ISafetyPlane
    function commitAtomicPolicyEpoch(AtomicPolicyEpoch calldata nextEpoch) external override onlyDeployer {
        uint64 currentEpochId = _currentPolicyEpoch.epochId;
        if (nextEpoch.epochId <= currentEpochId) {
            revert NonMonotonicPolicyEpoch(nextEpoch.epochId, currentEpochId);
        }
        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 effectiveActivatedAt = nextEpoch.activatedAt == 0 ? uint64(block.timestamp) : nextEpoch.activatedAt;
        _currentPolicyEpoch = AtomicPolicyEpoch({
            epochId: nextEpoch.epochId,
            policyId: nextEpoch.policyId,
            policyVersion: nextEpoch.policyVersion,
            requireRegisteredClaim: nextEpoch.requireRegisteredClaim,
            requireActionScope: nextEpoch.requireActionScope,
            policyBundleHash: nextEpoch.policyBundleHash,
            activatedAt: effectiveActivatedAt
        });
        emit AtomicPolicyEpochCommitted(
            nextEpoch.epochId,
            nextEpoch.policyId,
            nextEpoch.policyVersion,
            nextEpoch.requireRegisteredClaim,
            nextEpoch.requireActionScope,
            nextEpoch.policyBundleHash,
            effectiveActivatedAt
        );
    }

    /// @inheritdoc ISafetyPlane
    function currentPolicyEpoch() external view override returns (AtomicPolicyEpoch memory) {
        return _currentPolicyEpoch;
    }

    /// @notice Ativa ou desativa veto global para testes do Stage 0.
    function setVetoAll(bool veto) external onlyDeployer {
        vetoAll = veto;
        emit VetoAllUpdated(veto);
    }

    /// @notice Ativa ou desativa veto para uma proposta específica em testes do Stage 0.
    /// @dev Nunca permite remover um `SAFETY_VETO` assinado já gravado no mapeamento append-only.
    function setProposalVeto(bytes32 proposalHash, bool veto) external onlyDeployer {
        if (!veto && permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }
        vetoedProposal[proposalHash] = veto;
        emit ProposalVetoUpdated(proposalHash, veto);
    }

    /// @notice Ativa ou desativa veto para um modelId específico em testes do Stage 0.
    function setModelVeto(bytes32 modelId, bool veto) external onlyDeployer {
        vetoedModel[modelId] = veto;
        emit ModelVetoUpdated(modelId, veto);
    }

    /// @notice Autoriza ou revoga um atendente humano na lista governada de testes do stub.
    function setAuthorizedAttendant(address attendant, bool allowed) external onlyDeployer {
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = allowed;
        emit AuthorizedAttendantUpdated(attendant, allowed);
    }

    /// @notice Revoga imediatamente um atendente humano na lista governada de testes do stub.
    function revokeAuthorizedAttendant(address attendant) external onlyDeployer {
        if (attendant == address(0)) revert ZeroAddress();
        authorizedAttendants[attendant] = false;
        emit AuthorizedAttendantUpdated(attendant, false);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `SAFETY_VETO`.
    function computeSignedVetoDigest(bytes32 proposalHash, bytes32 reasonCode) public view returns (bytes32) {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(abi.encode("SAFETY_VETO", block.chainid, address(this), proposalHash, effectiveReason));
    }

    /// @inheritdoc ISafetyPlane
    /// @dev Stub Stage 0: restrito ao deployer, sem verificador criptográfico externo, mantendo semântica append-only.
    function recordSignedSafetyVeto(
        bytes32 proposalHash,
        bytes32 reasonCode,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external override onlyDeployer returns (bytes32 vetoHash) {
        if (proposalHash == bytes32(0) || signature.length == 0 || pubkey.length == 0) {
            revert InvalidVetoSignature();
        }
        if (permanentSafetyVeto[proposalHash]) {
            revert SignedVetoIrreversible(proposalHash);
        }

        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        vetoHash = computeSignedVetoDigest(proposalHash, effectiveReason);

        bool wasHeld = _proposalHoldState[proposalHash] == ProposalHoldState.HELD;
        permanentSafetyVeto[proposalHash] = true;
        vetoedProposal[proposalHash] = true;
        _proposalHoldState[proposalHash] = ProposalHoldState.ESCALATED_VETO;
        _signedSafetyVetos[proposalHash] = SignedSafetyVeto({
            active: true,
            vetoHash: vetoHash,
            guardian: msg.sender,
            reasonCode: effectiveReason,
            signatureScheme: signatureScheme,
            signature: signature,
            // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
            // forge-lint: disable-next-line(unsafe-typecast)
            recordedAt: uint64(block.timestamp)
        });

        emit SignedSafetyVetoRecorded(proposalHash, vetoHash, msg.sender, effectiveReason, signatureScheme);
        if (wasHeld) {
            emit ProposalHoldEscalated(proposalHash, vetoHash, msg.sender);
        }
    }

    /// @inheritdoc ISafetyPlane
    function getSignedSafetyVeto(bytes32 proposalHash) external view override returns (SignedSafetyVeto memory) {
        return _signedSafetyVetos[proposalHash];
    }

    /// @inheritdoc ISafetyPlane
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        if (permanentSafetyVeto[proposalHash]) {
            return (false, ReasonCodes.SAFETY_VETO);
        }
        if (vetoAll) {
            return (false, ReasonCodes.REJECTED_SAFETY_PLANE);
        }
        if (_proposalHoldState[proposalHash] == ProposalHoldState.HELD) {
            return (false, ReasonCodes.SAFETY_HOLD);
        }
        if (vetoedProposal[proposalHash] || vetoedModel[modelId]) {
            return (false, ReasonCodes.REJECTED_SAFETY_PLANE);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlane
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId, bytes32)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return isActionAllowed(proposalHash, modelId);
    }

    /// @inheritdoc ISafetyPlane
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return isActionAllowed(proposalHash, modelId);
    }

    /// @inheritdoc ISafetyPlane
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32, bytes32)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return isActionAllowed(proposalHash, modelId);
    }

    /// @notice Configura o teto efetivo de gás retornado pelo stub em testes (0 simula teto não configurado).
    function setEffectiveMaxGas(uint256 maxGas) external onlyDeployer {
        stubMaxGas = maxGas;
    }

    /// @notice Configura se `effectiveMaxGas` / `getEffectiveMaxGas` devem reverter em testes fail-closed.
    function setRevertEffectiveMaxGas(bool shouldRevert) external onlyDeployer {
        revertEffectiveMaxGas = shouldRevert;
    }

    /// @notice Configura o orçamento padrão de gás por janela no stub para testes Stage 0.
    function setDefaultWindowGasBudget(uint256 gasBudget) external onlyDeployer {
        defaultWindowGasBudget = gasBudget;
    }

    /// @inheritdoc ISafetyPlaneV2
    function effectiveMaxGas(bytes32) public view virtual override returns (uint256) {
        if (revertEffectiveMaxGas) revert EffectiveMaxGasUnavailable();
        return stubMaxGas;
    }

    /// @inheritdoc ISafetyPlaneV2
    function recordGasConsumption(bytes32 modelId, uint256 gasUsed) external override {
        lastRecordedGas[modelId] = gasUsed;
    }

    /// @inheritdoc ISafetyPlane
    function consumeActionBudget(bytes32 proposalHash, bytes32 modelId, bytes32)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return isActionAllowed(proposalHash, modelId);
    }

    /// @inheritdoc ISafetyPlane
    function getEffectiveMaxGas(bytes32 modelId) external view override returns (uint256) {
        return effectiveMaxGas(modelId);
    }

    /// @inheritdoc ISafetyPlane
    function isConsentScopeActive(bytes32 scope) external pure override returns (bool) {
        return scope != bytes32(0);
    }

    /// @inheritdoc ISafetyPlane
    function strictConsentRegistry() external pure override returns (bool) {
        return false;
    }

    /// @inheritdoc ISafetyPlane
    function prohibitedPiiScopes(bytes32) external pure override returns (bool) {
        return false;
    }

    /// @inheritdoc ISafetyPlane
    function isAuthorizedAttendant(address attendant) external view override returns (bool) {
        return attendant != address(0) && authorizedAttendants[attendant];
    }

    /// @inheritdoc ISafetyPlane
    function evaluateCompliance(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32,
        bytes calldata,
        ComplianceContext calldata
    ) external view override returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason) {
        (allowed, reasonCode) = isActionAllowed(proposalHash, modelId);
        vetoReason = allowed ? bytes32(0) : reasonCode;
    }

    /// @inheritdoc ISafetyPlane
    function isStrictContextAllowed(StrictSafetyContext calldata ctx, bytes calldata)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason)
    {
        (allowed, reasonCode) = isActionAllowed(ctx.proposalHash, ctx.modelId);
        vetoReason = allowed ? bytes32(0) : reasonCode;
    }

    /// @inheritdoc ISafetyPlane
    function evaluateStrictAction(StrictSafetyContext calldata ctx, bytes calldata payload)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason)
    {
        return isStrictContextAllowed(ctx, payload);
    }
}

/// @title SeamS7Stub
/// @notice Stub exclusivo de testes do Seam S7 (`ISeamS7`) para validação determinística da conjunção `S3 && S7 -> E_EXEC`.
contract SeamS7Stub is ISeamS7 {
    bool public approved = true;
    bool public shouldRevert = false;
    bytes32 public rejectReason = ReasonCodes.REJECTED_SEAM_S7_FAILED;

    function setApproved(bool approved_) external {
        approved = approved_;
    }

    function setShouldRevert(bool shouldRevert_) external {
        shouldRevert = shouldRevert_;
    }

    function setRejectReason(bytes32 reason_) external {
        rejectReason = reason_;
    }

    function verifySeamS7(bytes32 proposalHash, bytes32 modelId, bytes32 messageHash, bytes32 signerKey)
        external
        view
        override
        returns (bool, bytes32, bytes32)
    {
        if (shouldRevert) {
            revert("SEAM_S7_UNAVAILABLE");
        }
        if (!approved) {
            return (false, rejectReason, bytes32(0));
        }
        bytes32 digest = keccak256(abi.encode("SEAM_S7", proposalHash, modelId, messageHash, signerKey));
        return (true, ReasonCodes.APPROVED, digest);
    }
}
