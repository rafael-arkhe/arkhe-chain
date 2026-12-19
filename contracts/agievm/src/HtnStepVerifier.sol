// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IHTNStepVerifier} from "./IHTNStepVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "./WormGraphReceiptAnchor.sol";

/// @title HtnStepVerifier
/// @notice Extensão on-chain dedicada à validação passo-a-passo de planos HTN atrás de `IHTNStepVerifier`.
/// @dev Valida `planId`, `stepIndex` monotônico sequencial (`1, 2, 3, ...`) e existência de `parentReceiptHash`
///      ancorado no `WormGraphReceiptAnchor`. O registro de progresso é restrito exclusivamente ao `ActionGate`.
contract HtnStepVerifier is IHTNStepVerifier {
    error Unauthorized();
    error ZeroAddress();
    error ActionGateAlreadySet();
    error ReceiptAnchorAlreadySet();
    error InvalidStepRecord();

    event ActionGateBound(address indexed actionGate);
    event ReceiptAnchorBound(address indexed receiptAnchor);

    address public immutable deployer;
    address public actionGate;
    WormGraphReceiptAnchor public receiptAnchor;

    mapping(bytes32 => PlanProgress) private _plans;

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

    /// @inheritdoc IHTNStepVerifier
    function recordStep(bytes32 planId, uint256 stepIndex, bytes32 receiptHash) external override {
        if (msg.sender != actionGate || actionGate == address(0)) {
            revert Unauthorized();
        }
        if (planId == bytes32(0) || stepIndex == 0 || receiptHash == bytes32(0)) {
            revert InvalidStepRecord();
        }

        _plans[planId] = PlanProgress({lastStepIndex: stepIndex, lastReceiptHash: receiptHash, initialized: true});
        emit HtnStepRecorded(planId, stepIndex, receiptHash);
    }

    /// @inheritdoc IHTNStepVerifier
    function getPlanProgress(bytes32 planId) external view override returns (PlanProgress memory) {
        return _plans[planId];
    }
}
