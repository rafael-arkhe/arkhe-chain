// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Adaptador plugável `IProofSchemeVerifier` para provas BLS12-381 (~128 bits de segurança)
///         direcionado aos pré-compilados EIP-2537 (`0x0b` G1ADD, `0x0c` G1MSM, `0x0f` PAIRING_CHECK).
/// @dev Permite configurar o endereço de despacho do pré-compilado de pareamento (padrão `0x0f` na
///      EVM Pectra/EIP-2537) e falha fechado diante de pré-compilado ausente, envelope malformado
///      ou entrada pública divergente.
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
    /// @notice Endereço canônico do pré-compilado EIP-2537 BLS12_PAIRING_CHECK.
    address public constant EIP2537_PAIRING_PRECOMPILE = address(0x0f);

    /// @notice Tamanho exato de um par (G1: 128 bytes + G2: 256 bytes) no formato EIP-2537.
    uint256 internal constant EIP2537_PAIR_BYTES = 384;

    /// @notice Endereço efetivo do verificador de pareamento BLS12-381 (0x0f em Pectra ou adaptador).
    address public immutable pairingPrecompile;

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    constructor(address pairingPrecompile_, bytes32 pinnedImageId_) {
        pairingPrecompile =
            pairingPrecompile_ == address(0) ? EIP2537_PAIRING_PRECOMPILE : pairingPrecompile_;
        pinnedImageId = pinnedImageId_;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` é codificado como `abi.encode(bytes32 imageId, bytes32 publicInputsHash, bytes pairingPayload)`
    ///      onde `pairingPayload` contém N >= 1 pares EIP-2537 (múltiplo exato de 384 bytes).
    function verifyProofEnvelope(
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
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

        if (
            pairingPayload.length == 0 || pairingPayload.length % EIP2537_PAIR_BYTES != 0
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Despacha a verificação de pareamento para o pré-compilado EIP-2537 (0x0f).
        address target = pairingPrecompile;
        bool callOk;
        uint256 returnSize;
        uint256 resultWord;
        assembly {
            callOk := staticcall(
                gas(),
                target,
                add(pairingPayload, 0x20),
                mload(pairingPayload),
                0x00,
                0x20
            )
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
