// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../../src/ActionGate.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

interface IMultiStepVm {
    function addr(uint256 privateKey) external pure returns (address);
    function sign(uint256 privateKey, bytes32 digest) external pure returns (uint8 v, bytes32 r, bytes32 s);
}

/// @title ActionGateMultiStepHelper
/// @notice Helper canônico consolidado para montagem e assinatura ECDSA de requisições `ActionRequestV2` multi-passo.
library ActionGateMultiStepHelper {
    IMultiStepVm internal constant VM = IMultiStepVm(address(uint160(uint256(keccak256("hevm cheat code")))));

    struct StepParams {
        bytes32 proposalHash;
        bytes32 modelId;
        uint256 nonce;
        bytes prompt;
        uint256 signerPk;
        bytes32 actionScope;
        uint256 capabilityFlags;
        bytes32 planId;
        uint256 stepIndex;
        bytes32 parentReceiptHash;
    }

    /// @notice Monta e assina via ECDSA secp256k1 uma requisição `ActionGate.ActionRequestV2` para um passo multi-passo.
    function buildSignedStep(ActionGate gate, StepParams memory params)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req)
    {
        address signer = VM.addr(params.signerPk);
        req.proposalHash = params.proposalHash;
        req.modelId = params.modelId;
        req.nonce = params.nonce;
        req.prompt = params.prompt;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = params.capabilityFlags;
        req.actionScope = params.actionScope;
        req.planId = params.planId;
        req.stepIndex = params.stepIndex;
        req.parentReceiptHash = params.parentReceiptHash;
        req.policyEpoch = gate.safetyPlane().currentPolicyEpoch().epochId;

        bytes32 digest = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = VM.sign(params.signerPk, digest);
        req.signature = abi.encodePacked(r, s, v);
    }
}
