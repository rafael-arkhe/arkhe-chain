// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IHTNCompositionalStepVerifier, IHTNStepVerifier, IHTNOodStepVerifier} from "./IHTNStepVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "./WormGraphReceiptAnchor.sol";

/// @title HtnStepVerifier
/// @notice Extensão on-chain dedicada à validação passo-a-passo de planos HTN, interrupção OOD
///         e enforcement composicional de trajetória atrás de `IHTNCompositionalStepVerifier`.
/// @dev Valida `planId`, `stepIndex` monotônico sequencial (`1, 2, 3, ...`), existência de `parentReceiptHash`
///      ancorado no `WormGraphReceiptAnchor`, envelope OOD e composição acumulada (`cumulativeRiskBps`,
///      `trajectoryMask`). O registro de progresso e a interrupção de horizonte são restritos ao `ActionGate`
///      (e configuração de envelope/política composicional ao `deployer`).
contract HtnStepVerifier is IHTNCompositionalStepVerifier {
    bytes32 public constant REJECTED_COMPOSITIONAL_RISK = keccak256("REJECTED_COMPOSITIONAL_RISK");

    uint256 public constant TRAJ_CAP_READ_SENSITIVE = 1 << 0;
    uint256 public constant TRAJ_CAP_NETWORK_EGRESS = 1 << 1;
    uint256 public constant TRAJ_CAP_PRIVILEGE_MUTATION = 1 << 2;
    uint256 public constant TRAJ_CAP_CODE_EXECUTION = 1 << 3;
    uint256 public constant TRAJ_CAP_PERSISTENCE = 1 << 4;

    error Unauthorized();
    error ZeroAddress();
    error ActionGateAlreadySet();
    error ReceiptAnchorAlreadySet();
    error InvalidStepRecord();

    event ActionGateBound(address indexed actionGate);
    event ReceiptAnchorBound(address indexed receiptAnchor);
    event PlanOodEnvelopeUpdated(
        bytes32 indexed planId, uint256 maxSteps, bytes32 indexed expectedScope, bytes32 indexed expectedModel
    );
    event OodStepFlagged(bytes32 indexed planId, uint256 indexed stepIndex, bool flagged);
    event ScopeCompositionalProfileUpdated(bytes32 indexed actionScope, uint256 riskBps, uint256 capabilityMask);
    event SkillCompositionalProfileUpdated(bytes32 indexed skillId, uint256 riskBps, uint256 capabilityMask);
    event PlanCompositionalPolicyUpdated(
        bytes32 indexed planId, uint256 maxCumulativeRiskBps, uint256 forbiddenTrajectoryMask
    );

    address public immutable deployer;
    address public actionGate;
    WormGraphReceiptAnchor public receiptAnchor;

    mapping(bytes32 => PlanProgress) private _plans;
    mapping(bytes32 => TrajectoryState) private _trajectories;
    mapping(bytes32 => bool) private _haltedPlans;
    mapping(bytes32 => bytes32) public planHaltReason;
    mapping(bytes32 => uint256) public planHaltedAtStep;
    mapping(bytes32 => uint256) public planMaxSteps;
    mapping(bytes32 => bytes32) public planExpectedScope;
    mapping(bytes32 => bytes32) public planExpectedModel;
    mapping(bytes32 => mapping(uint256 => bool)) public oodFlaggedStep;
    mapping(bytes32 => uint256) public scopeRiskBps;
    mapping(bytes32 => uint256) public scopeCapabilityMask;
    mapping(bytes32 => uint256) public skillRiskBps;
    mapping(bytes32 => uint256) public skillCapabilityMask;
    mapping(bytes32 => uint256) public planMaxCumulativeRiskBps;
    mapping(bytes32 => uint256) public planForbiddenTrajectoryMask;

    constructor(address actionGate_, WormGraphReceiptAnchor receiptAnchor_) {
        deployer = msg.sender;
        if (actionGate_ != address(0)) {
            actionGate = actionGate_;
            emit ActionGateBound(actionGate_);
        }
        if (address(receiptAnchor_) != address(0)) {
            receiptAnchor = receiptAnchor_;
            emit ReceiptAnchorBound(address(receiptAnchor_));
        }
    }

    /// @notice Vincula o contrato `ActionGate` autorizado uma única vez; restrito ao deployer.
    function setActionGate(address actionGate_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (actionGate_ == address(0)) revert ZeroAddress();
        if (actionGate != address(0)) revert ActionGateAlreadySet();
        actionGate = actionGate_;
        emit ActionGateBound(actionGate_);
    }

    /// @notice Vincula o contrato `WormGraphReceiptAnchor` uma única vez; restrito ao deployer.
    function setReceiptAnchor(WormGraphReceiptAnchor receiptAnchor_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (address(receiptAnchor_) == address(0)) revert ZeroAddress();
        if (address(receiptAnchor) != address(0)) revert ReceiptAnchorAlreadySet();
        receiptAnchor = receiptAnchor_;
        emit ReceiptAnchorBound(address(receiptAnchor_));
    }

    /// @notice Configura o envelope operacional OOD opcional para um `planId`; restrito ao deployer.
    /// @dev Valores zerados (`0` ou `bytes32(0)`) desativam a restrição correspondente.
    function setPlanEnvelope(bytes32 planId, uint256 maxSteps, bytes32 expectedScope, bytes32 expectedModel) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (planId == bytes32(0)) revert InvalidStepRecord();
        planMaxSteps[planId] = maxSteps;
        planExpectedScope[planId] = expectedScope;
        planExpectedModel[planId] = expectedModel;
        emit PlanOodEnvelopeUpdated(planId, maxSteps, expectedScope, expectedModel);
    }

    /// @notice Marca ou desmarca um passo `(planId, stepIndex)` como violação OOD detectada; restrito ao deployer.
    function flagOodStep(bytes32 planId, uint256 stepIndex, bool flagged) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (planId == bytes32(0)) revert InvalidStepRecord();
        oodFlaggedStep[planId][stepIndex] = flagged;
        emit OodStepFlagged(planId, stepIndex, flagged);
    }

    /// @notice Configura o perfil composicional (`riskBps`, `capabilityMask`) associado a um `actionScope`; restrito ao deployer.
    function setScopeCompositionalProfile(bytes32 actionScope, uint256 riskBps, uint256 capabilityMask) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (actionScope == bytes32(0)) revert InvalidStepRecord();
        scopeRiskBps[actionScope] = riskBps;
        scopeCapabilityMask[actionScope] = capabilityMask;
        emit ScopeCompositionalProfileUpdated(actionScope, riskBps, capabilityMask);
    }

    /// @notice Configura o perfil composicional (`riskBps`, `capabilityMask`) associado a um `skillId`; restrito ao deployer.
    function setSkillCompositionalProfile(bytes32 skillId, uint256 riskBps, uint256 capabilityMask) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (skillId == bytes32(0)) revert InvalidStepRecord();
        skillRiskBps[skillId] = riskBps;
        skillCapabilityMask[skillId] = capabilityMask;
        emit SkillCompositionalProfileUpdated(skillId, riskBps, capabilityMask);
    }

    /// @notice Configura a política composicional de trajetória (`maxCumulativeRiskBps`, `forbiddenTrajectoryMask`) para um `planId`; restrito ao deployer.
    function setPlanCompositionalPolicy(bytes32 planId, uint256 maxCumulativeRiskBps, uint256 forbiddenTrajectoryMask)
        external
    {
        if (msg.sender != deployer) revert Unauthorized();
        if (planId == bytes32(0)) revert InvalidStepRecord();
        planMaxCumulativeRiskBps[planId] = maxCumulativeRiskBps;
        planForbiddenTrajectoryMask[planId] = forbiddenTrajectoryMask;
        emit PlanCompositionalPolicyUpdated(planId, maxCumulativeRiskBps, forbiddenTrajectoryMask);
    }

    /// @inheritdoc IHTNStepVerifier
    function verifyStep(bytes32 planId, uint256 stepIndex, bytes32 parentReceiptHash)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (planId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_HTN_INVALID_PLAN);
        }
        if (_haltedPlans[planId]) {
            return (false, ReasonCodes.REJECTED_PLAN_HALTED);
        }
        if (stepIndex == 0) {
            return (false, ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
        }

        PlanProgress memory prog = _plans[planId];
        if (!prog.initialized) {
            if (stepIndex != 1) {
                return (false, ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
            }
            if (parentReceiptHash != bytes32(0)) {
                if (address(receiptAnchor) == address(0) || receiptAnchor.sequenceByReceiptHash(parentReceiptHash) == 0)
                {
                    return (false, ReasonCodes.REJECTED_HTN_PARENT_NOT_ANCHORED);
                }
            }
            return (true, ReasonCodes.APPROVED);
        }

        if (stepIndex != prog.lastStepIndex + 1) {
            return (false, ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
        }

        if (
            parentReceiptHash == bytes32(0) || address(receiptAnchor) == address(0)
                || receiptAnchor.sequenceByReceiptHash(parentReceiptHash) == 0
        ) {
            return (false, ReasonCodes.REJECTED_HTN_PARENT_NOT_ANCHORED);
        }

        if (parentReceiptHash != prog.lastReceiptHash) {
            return (false, ReasonCodes.REJECTED_HTN_STEP_OUT_OF_ORDER);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc IHTNOodStepVerifier
    function verifyOodStep(OodStepContext calldata ctx)
        external
        view
        override
        returns (bool inDistribution, bytes32 reasonCode)
    {
        if (ctx.planId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_HTN_INVALID_PLAN);
        }
        if (_haltedPlans[ctx.planId]) {
            return (false, ReasonCodes.REJECTED_PLAN_HALTED);
        }
        if (oodFlaggedStep[ctx.planId][ctx.stepIndex]) {
            return (false, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        }
        uint256 maxSteps = planMaxSteps[ctx.planId];
        if (maxSteps > 0 && ctx.stepIndex > maxSteps) {
            return (false, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        }
        bytes32 expectedScope = planExpectedScope[ctx.planId];
        if (expectedScope != bytes32(0) && ctx.actionScope != expectedScope) {
            return (false, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        }
        bytes32 expectedModel = planExpectedModel[ctx.planId];
        if (expectedModel != bytes32(0) && ctx.modelId != expectedModel) {
            return (false, ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc IHTNOodStepVerifier
    function isPlanHalted(bytes32 planId) external view override returns (bool) {
        return _haltedPlans[planId];
    }

    /// @inheritdoc IHTNOodStepVerifier
    function haltPlan(bytes32 planId, uint256 stepIndex, bytes32 reasonCode, bytes32 proposalHash) external override {
        if (msg.sender != actionGate || actionGate == address(0)) {
            revert Unauthorized();
        }
        if (planId == bytes32(0)) {
            revert InvalidStepRecord();
        }
        if (!_haltedPlans[planId]) {
            bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.REJECTED_OOD_HORIZON_VIOLATION : reasonCode;
            _haltedPlans[planId] = true;
            planHaltReason[planId] = effectiveReason;
            planHaltedAtStep[planId] = stepIndex;
            emit HtnPlanHalted(planId, stepIndex, effectiveReason, proposalHash);
        }
    }

    /// @inheritdoc IHTNStepVerifier
    function recordStep(bytes32 planId, uint256 stepIndex, bytes32 receiptHash) external override {
        if (msg.sender != actionGate || actionGate == address(0)) {
            revert Unauthorized();
        }
        if (planId == bytes32(0) || stepIndex == 0 || receiptHash == bytes32(0)) {
            revert InvalidStepRecord();
        }
        if (_haltedPlans[planId]) {
            revert HorizonOodHalted(planId, stepIndex, ReasonCodes.REJECTED_PLAN_HALTED);
        }

        _plans[planId] = PlanProgress({lastStepIndex: stepIndex, lastReceiptHash: receiptHash, initialized: true});
        emit HtnStepRecorded(planId, stepIndex, receiptHash);
    }

    /// @inheritdoc IHTNStepVerifier
    function getPlanProgress(bytes32 planId) external view override returns (PlanProgress memory) {
        return _plans[planId];
    }

    /// @inheritdoc IHTNCompositionalStepVerifier
    function verifyCompositionalStep(CompositionalStepContext calldata ctx)
        external
        view
        override
        returns (bool allowed, uint256 cumulativeRiskBps, uint256 trajectoryMask, bytes32 reasonCode)
    {
        if (ctx.planId == bytes32(0)) {
            return (false, 0, 0, ReasonCodes.REJECTED_HTN_INVALID_PLAN);
        }

        TrajectoryState memory prev = _trajectories[ctx.planId];
        uint256 nextRisk = prev.cumulativeRiskBps + scopeRiskBps[ctx.actionScope] + skillRiskBps[ctx.skillId];
        if (ctx.cumulativeRiskBps > nextRisk) {
            nextRisk = ctx.cumulativeRiskBps;
        }
        uint256 nextMask = prev.trajectoryMask | scopeCapabilityMask[ctx.actionScope] | skillCapabilityMask[ctx.skillId]
            | ctx.trajectoryMask;

        if (_haltedPlans[ctx.planId] || prev.halted) {
            revert PlanHorizonHalted(ctx.planId, ctx.stepIndex, nextRisk, nextMask, ReasonCodes.REJECTED_PLAN_HALTED);
        }

        uint256 forbiddenMask = planForbiddenTrajectoryMask[ctx.planId];
        if (forbiddenMask != 0 && (nextMask & forbiddenMask) == forbiddenMask) {
            revert PlanHorizonHalted(ctx.planId, ctx.stepIndex, nextRisk, nextMask, REJECTED_COMPOSITIONAL_RISK);
        }

        uint256 maxRisk = planMaxCumulativeRiskBps[ctx.planId];
        if (maxRisk > 0 && nextRisk > maxRisk) {
            revert PlanHorizonHalted(ctx.planId, ctx.stepIndex, nextRisk, nextMask, REJECTED_COMPOSITIONAL_RISK);
        }

        return (true, nextRisk, nextMask, ReasonCodes.APPROVED);
    }

    /// @inheritdoc IHTNCompositionalStepVerifier
    function recordCompositionalStep(
        bytes32 planId,
        uint256 stepIndex,
        bytes32 receiptHash,
        bytes32 actionScope,
        bytes32 skillId,
        uint256 /* capabilityFlags */
    ) external override returns (uint256 cumulativeRiskBps, uint256 trajectoryMask) {
        if (msg.sender != actionGate || actionGate == address(0)) {
            revert Unauthorized();
        }
        if (planId == bytes32(0) || receiptHash == bytes32(0)) {
            revert InvalidStepRecord();
        }

        TrajectoryState storage state = _trajectories[planId];
        uint256 nextRisk = state.cumulativeRiskBps + scopeRiskBps[actionScope] + skillRiskBps[skillId];
        uint256 nextMask = state.trajectoryMask | scopeCapabilityMask[actionScope] | skillCapabilityMask[skillId];

        if (_haltedPlans[planId] || state.halted) {
            revert PlanHorizonHalted(planId, stepIndex, nextRisk, nextMask, ReasonCodes.REJECTED_PLAN_HALTED);
        }

        uint256 forbiddenMask = planForbiddenTrajectoryMask[planId];
        if (forbiddenMask != 0 && (nextMask & forbiddenMask) == forbiddenMask) {
            revert PlanHorizonHalted(planId, stepIndex, nextRisk, nextMask, REJECTED_COMPOSITIONAL_RISK);
        }

        uint256 maxRisk = planMaxCumulativeRiskBps[planId];
        if (maxRisk > 0 && nextRisk > maxRisk) {
            revert PlanHorizonHalted(planId, stepIndex, nextRisk, nextMask, REJECTED_COMPOSITIONAL_RISK);
        }

        state.cumulativeRiskBps = nextRisk;
        state.trajectoryMask = nextMask;
        state.lastStepIndex = stepIndex;

        emit CompositionalTrajectoryUpdated(planId, stepIndex, nextRisk, nextMask);
        return (nextRisk, nextMask);
    }

    /// @inheritdoc IHTNCompositionalStepVerifier
    function getTrajectoryState(bytes32 planId) external view override returns (TrajectoryState memory state) {
        state = _trajectories[planId];
        if (_haltedPlans[planId]) {
            state.halted = true;
        }
    }
}
