// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Verificador Groth16 sobre BLS12-381 (~128 bits de segurança) com chave de verificação
///         imutável fixada na implantação e verificação criptográfica via pré-compilados EIP-2537
///         (`0x0b` G1ADD, `0x0c` G1MSM, `0x0f` PAIRING_CHECK).
/// @dev Nunca aceita buffers de pareamento montados pelo chamador. Valida limites de campo base
///      (`< p` com 16 bytes de padding zero), escalares (`< r`), rejeita ponto no infinito e
///      falha fechado diante de pré-compilados EIP-2537 ausentes ou pontos fora do subgrupo.
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
    /// @notice Endereços canônicos dos pré-compilados EIP-2537 (Pectra).
    address public constant EIP2537_G1ADD_PRECOMPILE = address(0x0b);
    address public constant EIP2537_G1MSM_PRECOMPILE = address(0x0c);
    address public constant EIP2537_PAIRING_PRECOMPILE = address(0x0f);

    /// @notice Ordem do subgrupo escalar F_r da curva BLS12-381.
    uint256 public constant BLS12_381_SCALAR_FIELD = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// @notice Ordem do campo base F_p da curva BLS12-381 dividida em (FP_HI, FP_LO) no formato EIP-2537 de 64 bytes.
    uint256 internal constant BLS12_381_FP_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_FP_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    /// @notice Tamanho exato do envelope estático: `abi.encode(bytes32 imageId, uint256[4] a, uint256[8] b, uint256[4] c)`.
    uint256 internal constant PROOF_ENVELOPE_BYTES = 544;

    /// @notice Deslocamentos de bytes no contrato de dados SSTORE2 da chave de verificação (após o byte STOP 0x00).
    uint256 internal constant VK_OFFSET_ALPHA1_BETA2 = 1; // 128 + 256 = 384 bytes
    uint256 internal constant VK_OFFSET_GAMMA2 = 385; // 256 bytes
    uint256 internal constant VK_OFFSET_DELTA2 = 641; // 256 bytes
    uint256 internal constant VK_OFFSET_IC0 = 897; // ic.length * 128 bytes

    error InvalidVerifyingKey();

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    /// @notice Quantidade exata de entradas públicas exigidas pela chave de verificação (`ic.length - 1`).
    uint256 public immutable publicInputsLength;

    /// @notice Resumo criptográfico imutável da chave de verificação fixada.
    bytes32 public immutable verifyingKeyHash;

    /// @dev Ponteiro SSTORE2 imutável contendo `[alpha1(128B), beta2(256B), gamma2(256B), delta2(256B), ic[0..n](128B*(n+1))]`.
    address private immutable _vkPointer;

    constructor(
        bytes32 pinnedImageId_,
        uint256[4] memory alpha1_,
        uint256[8] memory beta2_,
        uint256[8] memory gamma2_,
        uint256[8] memory delta2_,
        uint256[4][] memory ic_
    ) {
        if (pinnedImageId_ == bytes32(0) || ic_.length < 2) {
            revert InvalidVerifyingKey();
        }
        if (!_isValidG1(alpha1_) || !_isValidG2(beta2_) || !_isValidG2(gamma2_) || !_isValidG2(delta2_)) {
            revert InvalidVerifyingKey();
        }
        for (uint256 i = 0; i < ic_.length; i++) {
            if (!_isValidG1(ic_[i])) {
                revert InvalidVerifyingKey();
            }
        }

        bytes memory packedVk = abi.encodePacked(alpha1_, beta2_, gamma2_, delta2_);
        for (uint256 i = 0; i < ic_.length; i++) {
            packedVk = abi.encodePacked(packedVk, ic_[i]);
        }

        address pointer = _writeDataContract(packedVk);
        if (pointer == address(0)) {
            revert InvalidVerifyingKey();
        }

        pinnedImageId = pinnedImageId_;
        publicInputsLength = ic_.length - 1;
        verifyingKeyHash = keccak256(abi.encode(pinnedImageId_, packedVk));
        _vkPointer = pointer;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev QUARANTINED: este adaptador falha fechado incondicionalmente até que um verificador
    ///      criptográfico auditado BLS12-381 com chave de verificação vinculada seja implantado.
    function verifyProofEnvelope(bytes32, bytes calldata, bytes32[] calldata)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function _isValidFp(uint256 hi, uint256 lo) internal pure returns (bool) {
        return hi < BLS12_381_FP_HI || (hi == BLS12_381_FP_HI && lo < BLS12_381_FP_LO);
    }

    function _isValidG1(uint256[4] memory p) internal pure returns (bool) {
        if (p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0) {
            return false;
        }
        return _isValidFp(p[0], p[1]) && _isValidFp(p[2], p[3]);
    }

    function _isValidG2(uint256[8] memory p) internal pure returns (bool) {
        if (p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[4] == 0 && p[5] == 0 && p[6] == 0 && p[7] == 0) {
            return false;
        }
        return _isValidFp(p[0], p[1]) && _isValidFp(p[2], p[3]) && _isValidFp(p[4], p[5]) && _isValidFp(p[6], p[7]);
    }

    function _negateG1(uint256[4] memory p) internal pure returns (uint256[4] memory neg) {
        neg[0] = p[0];
        neg[1] = p[1];
        if (p[2] == 0 && p[3] == 0) {
            return neg;
        }
        if (p[3] <= BLS12_381_FP_LO) {
            neg[3] = BLS12_381_FP_LO - p[3];
            neg[2] = BLS12_381_FP_HI - p[2];
        } else {
            unchecked {
                neg[3] = BLS12_381_FP_LO - p[3];
                neg[2] = BLS12_381_FP_HI - p[2] - 1;
            }
        }
    }

    function _writeDataContract(bytes memory data) internal returns (address pointer) {
        bytes memory runtimeCode = abi.encodePacked(bytes1(0x00), data);
        if (runtimeCode.length > type(uint16).max) {
            revert InvalidVerifyingKey();
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory initCode =
            abi.encodePacked(hex"61", uint16(runtimeCode.length), hex"80600c6000396000f3", runtimeCode);
        assembly {
            pointer := create(0, add(initCode, 32), mload(initCode))
        }
    }
}
