// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {IWinterfellStarkVerifier} from "./IWinterfellStarkVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Adaptador fail-closed para verificação STARK pós-quântica baseada em hash
///         (`PROOF_SCHEME_PQ_STARK_HASH`) atrás da interface `IProofSchemeVerifier`.
/// @dev Delega 100% da verificação criptográfica a um verificador externo auditado Winterfell
///      (Arbitrum Stylus / WASM reutilizando `winter-verifier-0.13` com `minSecurityBits >= 96`).
///      Quando `externalVerifier == address(0)`, qualquer prova falha fechada com
///      `ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME`.
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    bytes32 public constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    /// @notice Piso mínimo obrigatório de segurança conjecturada (em paridade com CosmWasm `verifiers.rs`).
    uint32 public constant MIN_SECURITY_BITS = 96;

    /// @notice Tamanho mínimo do cabeçalho do envelope canônico Winterfell (`32` bytes `image_id` + `16` bytes `final_state`).
    uint256 public constant MIN_WINTERFELL_ENVELOPE_BYTES = 48;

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
            _validateExternalVerifier(externalVerifier_, pinnedImageId_, minSecurityBits_);
            externalVerifier = externalVerifier_;
            emit ExternalVerifierUpdated(address(0), externalVerifier_);
        }
    }

    /// @notice Configura ou remove (quarentena fail-closed com `address(0)`) o verificador externo Winterfell.
    function setExternalVerifier(address newVerifier) external onlyGovernance {
        if (newVerifier != address(0)) {
            _validateExternalVerifier(newVerifier, pinnedImageId, minSecurityBits);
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

        if (proofEnvelope.length < MIN_WINTERFELL_ENVELOPE_BYTES || publicInputs.length != 2) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (bytes32(proofEnvelope[0:32]) != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        try IWinterfellStarkVerifier(ext).verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs) returns (
            bool ok, bytes32 code
        ) {
            if (!ok) {
                return (false, code == bytes32(0) ? ReasonCodes.REJECTED_INVALID_PROOF : code);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
    }

    function _validateExternalVerifier(address verifier, bytes32 expectedImageId, uint32 requiredSecurityBits)
        internal
        view
    {
        if (verifier.code.length == 0) {
            revert InvalidStarkParameters();
        }
        try IWinterfellStarkVerifier(verifier).minSecurityBits() returns (uint32 bits) {
            if (bits < requiredSecurityBits) {
                revert InvalidStarkParameters();
            }
        } catch {
            revert InvalidStarkParameters();
        }
        try IWinterfellStarkVerifier(verifier).pinnedImageId() returns (bytes32 extImageId) {
            if (extImageId != expectedImageId) {
                revert InvalidStarkParameters();
            }
        } catch {
            revert InvalidStarkParameters();
        }
    }
}
