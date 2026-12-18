// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "../../src/IProofSchemeVerifier.sol";
import {IWinterfellStarkVerifier} from "../../src/IWinterfellStarkVerifier.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";

/// @title MockWinterfellStarkVerifier
/// @notice Verificador externo Winterfell simulado exclusivo para testes Foundry de costura
///         (`PROOF_SCHEME_PQ_STARK_HASH`). Valida o envelope canônico Winterfell (`image_id ||
///         final_state || winter_proof_bytes`) e rejeita qualquer mutação ou prova forjada.
///         Nunca deve ser implantado em produção.
contract MockWinterfellStarkVerifier is IWinterfellStarkVerifier {
    /// @notice Declaração explícita de que este contrato é um mock restrito a testes.
    bool public constant IS_TEST_ONLY_MOCK = true;

    bytes32 public immutable override pinnedImageId;
    uint32 public immutable override minSecurityBits;

    mapping(bytes32 => bool) private _acceptedBindings;

    constructor(bytes32 pinnedImageId_, uint32 minSecurityBits_) {
        pinnedImageId = pinnedImageId_;
        minSecurityBits = minSecurityBits_;
    }

    /// @notice Registra um par canônico `(proofEnvelope, publicInputs)` previamente verificado
    ///         por `winter-verifier-0.13` (`circuits/schemes/test_vectors.json`).
    function registerCanonicalProof(bytes calldata proofEnvelope, bytes32[] calldata publicInputs) external {
        bytes32 binding = keccak256(abi.encode(proofEnvelope, publicInputs));
        _acceptedBindings[binding] = true;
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
        if (minSecurityBits < 96) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (proofEnvelope.length < 48 || publicInputs.length != 2) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 envelopeImageId = bytes32(proofEnvelope[0:32]);
        if (envelopeImageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 binding = keccak256(abi.encode(proofEnvelope, publicInputs));
        if (!_acceptedBindings[binding]) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
