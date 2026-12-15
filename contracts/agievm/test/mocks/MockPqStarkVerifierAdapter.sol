// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "../../src/IProofSchemeVerifier.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title MockPqStarkVerifierAdapter
/// @notice Adaptador simulado exclusivo de testes para exercícios de cutover de governança
///         (`PROOF_SCHEME_PQ_STARK_HASH`). Nunca deve ser implantado em produção.
contract MockPqStarkVerifierAdapter is IProofSchemeVerifier {
    /// @notice Declaração explícita de que este contrato é um mock restrito a testes.
    bool public constant IS_TEST_ONLY_MOCK = true;

    bytes32 public constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    bytes32 public immutable pinnedImageId;
    uint8 public immutable minFriLayers;

    constructor(bytes32 pinnedImageId_, uint8 minFriLayers_) {
        pinnedImageId = pinnedImageId_;
        minFriLayers = minFriLayers_ == 0 ? 1 : minFriLayers_;
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (proofEnvelope.length < 192 || publicInputs.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (
            bytes32 imageId,
            bytes32 traceRoot,
            bytes32 friRoot,
            bytes32 leafDigest,
            bytes32[] memory merkleBranch,
            bytes32 querySeal
        ) = abi.decode(proofEnvelope, (bytes32, bytes32, bytes32, bytes32, bytes32[], bytes32));

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (
            traceRoot == bytes32(0) || friRoot == bytes32(0) || leafDigest == bytes32(0)
                || merkleBranch.length < minFriLayers
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 computed = leafDigest;
        for (uint256 i = 0; i < merkleBranch.length; i++) {
            bytes32 sibling = merkleBranch[i];
            if (computed <= sibling) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
        }
        if (computed != friRoot) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 expectedSeal =
            keccak256(abi.encode(PQ_STARK_DOMAIN, imageId, traceRoot, friRoot, keccak256(abi.encode(publicInputs))));
        if (querySeal != expectedSeal) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
