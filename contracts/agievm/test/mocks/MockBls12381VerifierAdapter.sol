// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "../../src/IProofSchemeVerifier.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title MockBls12381VerifierAdapter
/// @notice Adaptador simulado exclusivo de testes para exercícios de cutover de governança
///         (`PROOF_SCHEME_BLS12_381_GROTH16`). Nunca deve ser implantado em produção.
contract MockBls12381VerifierAdapter is IProofSchemeVerifier {
    /// @notice Declaração explícita de que este contrato é um mock restrito a testes.
    bool public constant IS_TEST_ONLY_MOCK = true;

    uint256 internal constant EIP2537_PAIR_BYTES = 384;

    address public immutable pairingPrecompile;
    bytes32 public immutable pinnedImageId;

    constructor(address pairingPrecompile_, bytes32 pinnedImageId_) {
        pairingPrecompile = pairingPrecompile_;
        pinnedImageId = pinnedImageId_;
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (proofEnvelope.length < 96 || publicInputs.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (bytes32 imageId, bytes32 publicInputsHash, bytes memory pairingPayload) =
            abi.decode(proofEnvelope, (bytes32, bytes32, bytes));

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 expectedInputsHash = keccak256(abi.encode(publicInputs));
        if (publicInputsHash != expectedInputsHash) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (pairingPayload.length == 0 || pairingPayload.length % EIP2537_PAIR_BYTES != 0) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        address target = pairingPrecompile;
        bool callOk;
        uint256 returnSize;
        uint256 resultWord;
        assembly {
            callOk := staticcall(gas(), target, add(pairingPayload, 0x20), mload(pairingPayload), 0x00, 0x20)
            returnSize := returndatasize()
            if eq(returnSize, 0x20) {
                resultWord := mload(0x00)
            }
        }

        if (!callOk || returnSize != 32 || resultWord != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
