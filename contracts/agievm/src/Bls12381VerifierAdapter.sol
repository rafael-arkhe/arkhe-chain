// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IBoundProofSchemeVerifier, IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Verificador Groth16 completo sobre BLS12-381 (~128 bits de segurança) com chave de
///         verificação imutável armazenada via SSTORE2 na implantação, usando os pré-compilados
///         EIP-2537 canônicos: `0x0b` (BLS12_G1ADD), `0x0c` (BLS12_G1MSM) e `0x0f` (BLS12_PAIRING_CHECK).
/// @dev Verifica a equação Groth16 completa:
///      `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`
///      onde `vk_x = IC[0] + sum_i (publicInputs[i] * IC[i + 1])`.
///      Opera estritamente em modo fail-closed diante de escalares >= r, coordenadas >= p,
///      pontos degenerados ou falha/ausência de pré-compilado EIP-2537.
contract Bls12381VerifierAdapter is IBoundProofSchemeVerifier {
    /// @notice Endereços canônicos dos pré-compilados EIP-2537 (Pectra/Prague).
    address public constant EIP2537_G1ADD_PRECOMPILE = address(0x0b);
    address public constant EIP2537_G1MSM_PRECOMPILE = address(0x0c);
    address public constant EIP2537_PAIRING_PRECOMPILE = address(0x0f);

    /// @notice Ordem do subgrupo escalar F_r de BLS12-381.
    uint256 public constant BLS12_381_R = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// @notice Módulo do corpo base F_p de BLS12-381 dividido em (hi: 16B úteis, lo: 32B).
    uint256 internal constant BLS12_381_P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    uint256 internal constant G1_BYTES = 128;
    uint256 internal constant G2_BYTES = 256;
    uint256 internal constant MSM_ENTRY_BYTES = 160;
    uint256 internal constant PAIRING_4_BYTES = 1536; // 4 * (128 + 256)

    /// @notice Deslocamentos de bytes no contrato de dados SSTORE2 da chave de verificação (após byte STOP 0x00).
    uint256 internal constant VK_OFFSET_ALPHA1_BETA2 = 1; // 128 + 256 = 384 bytes
    uint256 internal constant VK_OFFSET_GAMMA2 = 385; // 256 bytes
    uint256 internal constant VK_OFFSET_DELTA2 = 641; // 256 bytes
    uint256 internal constant VK_OFFSET_IC0 = 897; // ic.length * 128 bytes

    error InvalidVerifyingKey();

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    /// @notice Quantidade exata de entradas públicas exigidas pela chave de verificação (`ic.length - 1`).
    uint256 public immutable publicInputCount;

    /// @notice Resumo criptográfico imutável da chave de verificação fixada.
    bytes32 public immutable verifyingKeyHash;

    /// @dev Ponteiro SSTORE2 imutável contendo `[alpha1(128B), beta2(256B), gamma2(256B), delta2(256B), ic[0..n](128B*(n+1))]`.
    address private immutable _vkPointer;

    /// @notice Implanta o adaptador BLS12-381 com chave de verificação imutável armazenada via SSTORE2.
    /// @param pinnedImageId_ Identificador de imagem / circuito fixado (não nulo).
    /// @param alpha1_ Ponto G1 alpha (128 bytes EIP-2537).
    /// @param beta2_ Ponto G2 beta (256 bytes EIP-2537).
    /// @param gamma2_ Ponto G2 gamma (256 bytes EIP-2537).
    /// @param delta2_ Ponto G2 delta (256 bytes EIP-2537).
    /// @param ic_ Vetor de pontos G1 IC[0..n] (cada um com 128 bytes EIP-2537, mínimo 2 pontos).
    constructor(
        bytes32 pinnedImageId_,
        bytes memory alpha1_,
        bytes memory beta2_,
        bytes memory gamma2_,
        bytes memory delta2_,
        bytes[] memory ic_
    ) {
        if (pinnedImageId_ == bytes32(0) || ic_.length < 2) {
            revert InvalidVerifyingKey();
        }
        if (
            !_isValidG1Memory(alpha1_) || !_isValidG2Memory(beta2_) || !_isValidG2Memory(gamma2_)
                || !_isValidG2Memory(delta2_)
        ) {
            revert InvalidVerifyingKey();
        }
        for (uint256 i = 0; i < ic_.length; i++) {
            if (!_isValidG1Memory(ic_[i])) {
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
        publicInputCount = ic_.length - 1;
        verifyingKeyHash = keccak256(abi.encode(pinnedImageId_, alpha1_, beta2_, gamma2_, delta2_, ic_));
        _vkPointer = pointer;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` é codificado como `abi.encode(bytes32 imageId, bytes proofA, bytes proofB, bytes proofC)`
    ///      onde `proofA` (128B G1), `proofB` (256B G2) e `proofC` (128B G1) seguem a codificação EIP-2537.
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return _verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }

    /// @inheritdoc IBoundProofSchemeVerifier
    function verifyBoundProofEnvelope(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 modelId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (
            publicInputs.length != 2 || uint256(publicInputs[0]) != uint256(actionDigest) % BLS12_381_R
                || uint256(publicInputs[1]) != uint256(modelId) % BLS12_381_R
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return _verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }

    function _verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        uint256 n = publicInputCount;
        if (publicInputs.length != n || proofEnvelope.length < 640) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 imageId;
        bytes memory proofA;
        bytes memory proofB;
        bytes memory proofC;
        try this.decodeProofEnvelope(proofEnvelope) returns (
            bytes32 decodedImageId, bytes memory decodedA, bytes memory decodedB, bytes memory decodedC
        ) {
            imageId = decodedImageId;
            proofA = decodedA;
            proofB = decodedB;
            proofC = decodedC;
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (!_isValidG1Memory(proofA) || !_isValidG2Memory(proofB) || !_isValidG1Memory(proofC)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        for (uint256 i = 0; i < n; i++) {
            if (uint256(publicInputs[i]) >= BLS12_381_R) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
        }

        address vkPtr = _vkPointer;

        // 1. Calcula msm = sum_{i=0}^{n-1} publicInputs[i] * IC[i + 1] via EIP-2537 0x0c (BLS12_G1MSM).
        bytes memory msmInput = new bytes(n * MSM_ENTRY_BYTES);
        for (uint256 i = 0; i < n; i++) {
            uint256 icCodeOffset = VK_OFFSET_IC0 + ((i + 1) * G1_BYTES);
            uint256 dstOffset = i * MSM_ENTRY_BYTES;
            bytes32 scalar = publicInputs[i];
            assembly {
                let dst := add(add(msmInput, 0x20), dstOffset)
                extcodecopy(vkPtr, dst, icCodeOffset, 128)
                mstore(add(dst, 128), scalar)
            }
        }

        (bytes memory msmResult, bool msmOk) = _callPrecompile(EIP2537_G1MSM_PRECOMPILE, msmInput, G1_BYTES);
        if (!msmOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 2. Calcula vk_x = IC[0] + msm via EIP-2537 0x0b (BLS12_G1ADD).
        bytes memory addInput = new bytes(2 * G1_BYTES);
        assembly {
            extcodecopy(vkPtr, add(addInput, 0x20), 897, 128)
        }
        _copyBytes(addInput, G1_BYTES, msmResult, G1_BYTES);

        (bytes memory vkX, bool addOk) = _callPrecompile(EIP2537_G1ADD_PRECOMPILE, addInput, G1_BYTES);
        if (!addOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 3. Nega A em G1: -A = (A.x, p - A.y).
        bytes memory negA = _negateG1(proofA);

        // 4. Monta os 4 pares EIP-2537 (1536 bytes): (-A, B), (alpha1, beta2), (vk_x, gamma2), (C, delta2).
        bytes memory pairingInput = new bytes(PAIRING_4_BYTES);
        _copyBytes(pairingInput, 0, negA, G1_BYTES);
        _copyBytes(pairingInput, 128, proofB, G2_BYTES);
        _copyBytes(pairingInput, 768, vkX, G1_BYTES);
        _copyBytes(pairingInput, 1152, proofC, G1_BYTES);
        assembly {
            let dst := add(pairingInput, 0x20)
            // Par 1: alpha1 (128B) || beta2 (256B)
            extcodecopy(vkPtr, add(dst, 384), 1, 384)
            // Par 2: gamma2 (256B)
            extcodecopy(vkPtr, add(dst, 896), 385, 256)
            // Par 3: delta2 (256B)
            extcodecopy(vkPtr, add(dst, 1280), 641, 256)
        }

        address target = EIP2537_PAIRING_PRECOMPILE;
        bool callOk;
        uint256 returnSize;
        uint256 resultWord;
        assembly {
            callOk := staticcall(gas(), target, add(pairingInput, 0x20), mload(pairingInput), 0x00, 0x20)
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

    function decodeProofEnvelope(bytes calldata proofEnvelope)
        external
        pure
        returns (bytes32 imageId, bytes memory proofA, bytes memory proofB, bytes memory proofC)
    {
        return abi.decode(proofEnvelope, (bytes32, bytes, bytes, bytes));
    }

    function _callPrecompile(address target, bytes memory input, uint256 expectedReturnSize)
        internal
        view
        returns (bytes memory output, bool ok)
    {
        output = new bytes(expectedReturnSize);
        uint256 returnSize;
        assembly {
            ok := staticcall(gas(), target, add(input, 0x20), mload(input), add(output, 0x20), expectedReturnSize)
            returnSize := returndatasize()
        }
        if (!ok || returnSize != expectedReturnSize) {
            return (output, false);
        }
        return (output, true);
    }

    function _negateG1(bytes memory p) internal pure returns (bytes memory out) {
        out = new bytes(G1_BYTES);
        uint256 xHi;
        uint256 xLo;
        uint256 yHi;
        uint256 yLo;
        assembly {
            xHi := mload(add(p, 0x20))
            xLo := mload(add(p, 0x40))
            yHi := mload(add(p, 0x60))
            yLo := mload(add(p, 0x80))
        }

        uint256 negYHi;
        uint256 negYLo;
        if (yHi != 0 || yLo != 0) {
            unchecked {
                uint256 borrow = BLS12_381_P_LO < yLo ? 1 : 0;
                negYLo = BLS12_381_P_LO - yLo;
                negYHi = BLS12_381_P_HI - yHi - borrow;
            }
        }

        assembly {
            mstore(add(out, 0x20), xHi)
            mstore(add(out, 0x40), xLo)
            mstore(add(out, 0x60), negYHi)
            mstore(add(out, 0x80), negYLo)
        }
    }

    function _isCanonicalFp(uint256 hi, uint256 lo) internal pure returns (bool) {
        return hi < BLS12_381_P_HI || (hi == BLS12_381_P_HI && lo < BLS12_381_P_LO);
    }

    function _isValidG1Memory(bytes memory p) internal pure returns (bool) {
        if (p.length != G1_BYTES) return false;
        uint256 xHi;
        uint256 xLo;
        uint256 yHi;
        uint256 yLo;
        assembly {
            xHi := mload(add(p, 0x20))
            xLo := mload(add(p, 0x40))
            yHi := mload(add(p, 0x60))
            yLo := mload(add(p, 0x80))
        }
        if ((xHi | xLo | yHi | yLo) == 0) return false;
        return _isCanonicalFp(xHi, xLo) && _isCanonicalFp(yHi, yLo);
    }

    function _isValidG2Memory(bytes memory p) internal pure returns (bool) {
        if (p.length != G2_BYTES) return false;
        uint256 orAll;
        for (uint256 i = 0; i < 4; i++) {
            uint256 hi;
            uint256 lo;
            uint256 offset = 0x20 + i * 64;
            assembly {
                hi := mload(add(p, offset))
                lo := mload(add(p, add(offset, 0x20)))
            }
            if (!_isCanonicalFp(hi, lo)) return false;
            orAll |= hi | lo;
        }
        return orAll != 0;
    }

    function _copyBytes(bytes memory dst, uint256 dstOffset, bytes memory src, uint256 len) internal pure {
        assembly {
            let dstPtr := add(add(dst, 0x20), dstOffset)
            let srcPtr := add(src, 0x20)
            for { let i := 0 } lt(i, len) { i := add(i, 0x20) } {
                mstore(add(dstPtr, i), mload(add(srcPtr, i)))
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
