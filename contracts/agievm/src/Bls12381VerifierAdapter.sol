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

    /// @notice Retorna o número de pontos `IC` fixados na chave de verificação ativa.
    function icLength() external view returns (uint256) {
        return _vkIc.length;
    }

    /// @notice Fixa ou rotaciona a chave de verificação Groth16 BLS12-381 sob governança,
    ///         validando coordenadas em `F_p`, pertencimento à curva e subgrupo via EIP-2537.
    function setVerifyingKey(
        uint256[4] calldata alpha1,
        uint256[8] calldata beta2,
        uint256[8] calldata gamma2,
        uint256[8] calldata delta2,
        uint256[4][] calldata ic
    ) external onlyGovernance {
        if (ic.length < 2) revert InvalidVerifyingKey();
        if (!_isValidG1InSubgroup(alpha1)) revert InvalidVerifyingKey();
        if (!_isValidG2InSubgroup(beta2)) revert InvalidVerifyingKey();
        if (!_isValidG2InSubgroup(gamma2)) revert InvalidVerifyingKey();
        if (!_isValidG2InSubgroup(delta2)) revert InvalidVerifyingKey();

        delete _vkIc;
        for (uint256 i = 0; i < ic.length; i++) {
            if (!_isValidG1InSubgroup(ic[i])) revert InvalidVerifyingKey();
            _vkIc.push(ic[i]);
        }

        _vkAlpha1 = alpha1;
        _vkBeta2 = beta2;
        _vkGamma2 = gamma2;
        _vkDelta2 = delta2;
        vkConfigured = true;

        bytes32 vkHash = keccak256(abi.encode(alpha1, beta2, gamma2, delta2, ic));
        verifyingKeyHash = vkHash;
        emit VerifyingKeyUpdated(vkHash, ic.length, msg.sender);
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` é codificado estaticamente como:
    ///      `abi.encode(bytes32 imageId, uint256[4] a, uint256[8] b, uint256[4] c)` (544 bytes).
    ///      Verifica a equação Groth16: `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        uint256 nInputs = publicInputsLength;
        if (publicInputs.length != nInputs || proofEnvelope.length != PROOF_ENVELOPE_BYTES) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (bytes32 imageId, uint256[4] memory a, uint256[8] memory b, uint256[4] memory c) =
            abi.decode(proofEnvelope, (bytes32, uint256[4], uint256[8], uint256[4]));

        if (imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        for (uint256 i = 0; i < nInputs; i++) {
            if (uint256(publicInputs[i]) >= BLS12_381_SCALAR_FIELD) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
        }

        if (!_isValidG1(a) || !_isValidG2(b) || !_isValidG1(c)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        address vkPtr = _vkPointer;

        // 1. Calcula msmRes = sum_{i=0}^{n-1} publicInputs[i] * IC[i + 1] via EIP-2537 G1MSM (0x0c).
        bytes memory msmInput = new bytes(nInputs * 160);
        for (uint256 i = 0; i < nInputs; i++) {
            uint256 scalar = uint256(publicInputs[i]);
            uint256 icCodeOffset = VK_OFFSET_IC0 + ((i + 1) * 128);
            uint256 dstOffset = i * 160;
            assembly {
                let dst := add(add(msmInput, 0x20), dstOffset)
                extcodecopy(vkPtr, dst, icCodeOffset, 128)
                mstore(add(dst, 128), scalar)
            }
        }

        uint256[4] memory msmRes;
        bool msmOk;
        uint256 msmRetSize;
        assembly {
            msmOk := staticcall(gas(), 0x0c, add(msmInput, 0x20), mload(msmInput), msmRes, 128)
            msmRetSize := returndatasize()
        }
        if (!msmOk || msmRetSize != 128) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 2. Calcula vk_x = IC[0] + msmRes via EIP-2537 G1ADD (0x0b).
        bytes memory addInput = new bytes(256);
        assembly {
            let dst := add(addInput, 0x20)
            extcodecopy(vkPtr, dst, 897, 128)
            mstore(add(dst, 128), mload(msmRes))
            mstore(add(dst, 160), mload(add(msmRes, 32)))
            mstore(add(dst, 192), mload(add(msmRes, 64)))
            mstore(add(dst, 224), mload(add(msmRes, 96)))
        }

        uint256[4] memory vkX;
        bool addOk;
        uint256 addRetSize;
        assembly {
            addOk := staticcall(gas(), 0x0b, add(addInput, 0x20), 256, vkX, 128)
            addRetSize := returndatasize()
        }
        if (!addOk || addRetSize != 128) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 3. Monta internamente os exatos 4 pares (1536 bytes) para EIP-2537 PAIRING_CHECK (0x0f):
        //    Par 0: (-A, B), Par 1: (alpha1, beta2), Par 2: (vk_x, gamma2), Par 3: (C, delta2).
        uint256[4] memory negA = _negateG1(a);
        bytes memory pairingInput = new bytes(1536);
        assembly {
            let dst := add(pairingInput, 0x20)

            // Par 0: -A (128B) || B (256B)
            mstore(dst, mload(negA))
            mstore(add(dst, 32), mload(add(negA, 32)))
            mstore(add(dst, 64), mload(add(negA, 64)))
            mstore(add(dst, 96), mload(add(negA, 96)))
            mstore(add(dst, 128), mload(b))
            mstore(add(dst, 160), mload(add(b, 32)))
            mstore(add(dst, 192), mload(add(b, 64)))
            mstore(add(dst, 224), mload(add(b, 96)))
            mstore(add(dst, 256), mload(add(b, 128)))
            mstore(add(dst, 288), mload(add(b, 160)))
            mstore(add(dst, 320), mload(add(b, 192)))
            mstore(add(dst, 352), mload(add(b, 224)))

            // Par 1: alpha1 (128B) || beta2 (256B)
            extcodecopy(vkPtr, add(dst, 384), 1, 384)

            // Par 2: vk_x (128B) || gamma2 (256B)
            mstore(add(dst, 768), mload(vkX))
            mstore(add(dst, 800), mload(add(vkX, 32)))
            mstore(add(dst, 832), mload(add(vkX, 64)))
            mstore(add(dst, 864), mload(add(vkX, 96)))
            extcodecopy(vkPtr, add(dst, 896), 385, 256)

            // Par 3: C (128B) || delta2 (256B)
            mstore(add(dst, 1152), mload(c))
            mstore(add(dst, 1184), mload(add(c, 32)))
            mstore(add(dst, 1216), mload(add(c, 64)))
            mstore(add(dst, 1248), mload(add(c, 96)))
            extcodecopy(vkPtr, add(dst, 1280), 641, 256)
        }

        bool pairOk;
        uint256 pairRetSize;
        uint256 resultWord;
        assembly {
            pairOk := staticcall(gas(), 0x0f, add(pairingInput, 0x20), 1536, 0x00, 0x20)
            pairRetSize := returndatasize()
            if eq(pairRetSize, 0x20) {
                resultWord := mload(0x00)
            }
        }

        if (!pairOk || pairRetSize != 32 || resultWord != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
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
