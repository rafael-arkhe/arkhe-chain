// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Adaptador fail-closed para verificação STARK pós-quântica baseada em hash
///         (`PROOF_SCHEME_PQ_STARK_HASH`) atrás da interface `IProofSchemeVerifier`.
/// @dev Caminho FRI inline em Solidity removido (delete-first). Delega a verificação
///      exclusivamente para um verificador externo Winterfell configurado pela governança.
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    bytes32 public constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    /// @notice Piso mínimo obrigatório de segurança conjecturada (em paridade com CosmWasm `verifiers.rs`).
    uint32 public constant MIN_SECURITY_BITS = 96;

    error Unauthorized();
    error InvalidStarkParameters();

    event ExternalVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);

    /// @notice Autoridade de governança.
    address public immutable governance;

    /// @notice Identificador de imagem / hash do programa AIR fixado.
    bytes32 public immutable pinnedImageId;

    /// @notice Piso mínimo de bits de segurança exigido do verificador externo Winterfell (`>= 96`).
    uint32 public immutable minSecurityBits;

    /// @notice Verificador externo Winterfell obrigatório (ex.: contrato Arbitrum Stylus/WASM) sob governança.
    address public externalVerifier;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, bytes32 pinnedImageId_, uint32 minSecurityBits_, address externalVerifier_) {
        if (governance_ == address(0)) revert Unauthorized();
        if (pinnedImageId_ == bytes32(0) || minSecurityBits_ < MIN_SECURITY_BITS) {
            revert InvalidStarkParameters();
        }

        governance = governance_;
        pinnedImageId = pinnedImageId_;
        minSecurityBits = minSecurityBits_;

        if (externalVerifier_ != address(0)) {
            if (externalVerifier_.code.length == 0) revert InvalidStarkParameters();
            externalVerifier = externalVerifier_;
            emit ExternalVerifierUpdated(address(0), externalVerifier_);
        }
    }

    /// @notice Configura ou remove (quarentena fail-closed com `address(0)`) o verificador externo Winterfell.
    function setExternalVerifier(address newVerifier) external onlyGovernance {
        if (newVerifier != address(0) && newVerifier.code.length == 0) {
            revert InvalidStarkParameters();
        }
        address prev = externalVerifier;
        externalVerifier = newVerifier;
        emit ExternalVerifierUpdated(prev, newVerifier);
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

        address ext = externalVerifier;
        if (ext == address(0) || ext.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }

        return IProofSchemeVerifier(ext).verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }
}
