// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Adaptador `IProofSchemeVerifier` para Groth16 sobre BLS12-381 (~128 bits de segurança)
///         com chave de verificação imutável fixada no deploy e verificação via pré-compilados
///         EIP-2537 (`0x0b` BLS12_G1ADD, `0x0c` BLS12_G1MSM e `0x0f` BLS12_PAIRING_CHECK).
/// @dev Todos os pontos de G1 são codificados no formato canônico EIP-2537 de 128 bytes
///      (`uint256[4] = [x_hi, x_lo, y_hi, y_lo]`, 16 bytes de zeros + 48 bytes big-endian por coordenada).
///      Todos os pontos de G2 são codificados no formato canônico EIP-2537 de 256 bytes
///      (`uint256[8] = [x_c0_hi, x_c0_lo, x_c1_hi, x_c1_lo, y_c0_hi, y_c0_lo, y_c1_hi, y_c1_lo]`).
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
    /// @notice Endereços canônicos dos pré-compilados EIP-2537 (Pectra).
    address public constant EIP2537_G1ADD_PRECOMPILE = address(0x0b);
    address public constant EIP2537_G1MSM_PRECOMPILE = address(0x0c);
    address public constant EIP2537_PAIRING_PRECOMPILE = address(0x0f);

    /// @notice Módulo do corpo base F_p da curva BLS12-381 (381 bits, dividido em hi/lo).
    ///         p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab
    uint256 internal constant BLS12_381_FP_HI =
        0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_FP_LO =
        0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    /// @notice Ordem do subgrupo escalar F_r da curva BLS12-381 (255 bits).
    uint256 public constant BLS12_381_SCALAR_FIELD =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// @notice Tamanho exato do envelope estruturado:
    ///         `abi.encode(bytes32 imageId, uint256[4] proofA, uint256[8] proofB, uint256[4] proofC)` = 544 bytes.
    uint256 internal constant STRUCTURED_ENVELOPE_BYTES = 544;

    /// @notice Limite superior de pontos IC para evitar estouro de gás na MSM.
    uint256 internal constant MAX_IC_LENGTH = 64;

    struct VerifyingKey {
        uint256[4] alpha;
        uint256[8] beta;
        uint256[8] gamma;
        uint256[8] delta;
        uint256[4][] ic;
    }

    error InvalidVerifyingKey();

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    /// @notice Hash canônico da chave de verificação imutável fixada no deploy.
    bytes32 public immutable verifyingKeyHash;

    /// @notice Quantidade de pontos IC fixados (`publicInputs.length == icLength - 1`).
    uint256 public immutable icLength;

    // Pontos imutáveis alpha (G1), beta (G2), gamma (G2), delta (G2) da chave de verificação.
    uint256 private immutable _alpha0;
    uint256 private immutable _alpha1;
    uint256 private immutable _alpha2;
    uint256 private immutable _alpha3;

    uint256 private immutable _beta0;
    uint256 private immutable _beta1;
    uint256 private immutable _beta2;
    uint256 private immutable _beta3;
    uint256 private immutable _beta4;
    uint256 private immutable _beta5;
    uint256 private immutable _beta6;
    uint256 private immutable _beta7;

    uint256 private immutable _gamma0;
    uint256 private immutable _gamma1;
    uint256 private immutable _gamma2;
    uint256 private immutable _gamma3;
    uint256 private immutable _gamma4;
    uint256 private immutable _gamma5;
    uint256 private immutable _gamma6;
    uint256 private immutable _gamma7;

    uint256 private immutable _delta0;
    uint256 private immutable _delta1;
    uint256 private immutable _delta2;
    uint256 private immutable _delta3;
    uint256 private immutable _delta4;
    uint256 private immutable _delta5;
    uint256 private immutable _delta6;
    uint256 private immutable _delta7;

    // Pontos IC imutáveis após o construtor (sem função mutadora).
    uint256[4][] private _ic;

    constructor(bytes32 pinnedImageId_, VerifyingKey memory vk_) {
        if (vk_.ic.length < 2 || vk_.ic.length > MAX_IC_LENGTH) {
            revert InvalidVerifyingKey();
        }
        if (!_isValidG1OnCurve(vk_.alpha)) revert InvalidVerifyingKey();
        if (!_isValidG2OnCurve(vk_.beta)) revert InvalidVerifyingKey();
        if (!_isValidG2OnCurve(vk_.gamma)) revert InvalidVerifyingKey();
        if (!_isValidG2OnCurve(vk_.delta)) revert InvalidVerifyingKey();
        if (
            _g2Equal(vk_.beta, vk_.gamma) || _g2Equal(vk_.gamma, vk_.delta)
                || _g2Equal(vk_.beta, vk_.delta)
        ) {
            revert InvalidVerifyingKey();
        }

        for (uint256 i = 0; i < vk_.ic.length; i++) {
            if (!_isValidG1OnCurve(vk_.ic[i])) revert InvalidVerifyingKey();
            _ic.push(vk_.ic[i]);
        }

        pinnedImageId = pinnedImageId_;
        icLength = vk_.ic.length;
        verifyingKeyHash = keccak256(abi.encode(vk_.alpha, vk_.beta, vk_.gamma, vk_.delta, vk_.ic));

        _alpha0 = vk_.alpha[0];
        _alpha1 = vk_.alpha[1];
        _alpha2 = vk_.alpha[2];
        _alpha3 = vk_.alpha[3];

        _beta0 = vk_.beta[0];
        _beta1 = vk_.beta[1];
        _beta2 = vk_.beta[2];
        _beta3 = vk_.beta[3];
        _beta4 = vk_.beta[4];
        _beta5 = vk_.beta[5];
        _beta6 = vk_.beta[6];
        _beta7 = vk_.beta[7];

        _gamma0 = vk_.gamma[0];
        _gamma1 = vk_.gamma[1];
        _gamma2 = vk_.gamma[2];
        _gamma3 = vk_.gamma[3];
        _gamma4 = vk_.gamma[4];
        _gamma5 = vk_.gamma[5];
        _gamma6 = vk_.gamma[6];
        _gamma7 = vk_.gamma[7];

        _delta0 = vk_.delta[0];
        _delta1 = vk_.delta[1];
        _delta2 = vk_.delta[2];
        _delta3 = vk_.delta[3];
        _delta4 = vk_.delta[4];
        _delta5 = vk_.delta[5];
        _delta6 = vk_.delta[6];
        _delta7 = vk_.delta[7];
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` deve ser `abi.encode(bytes32 imageId, uint256[4] proofA, uint256[8] proofB, uint256[4] proofC)`.
    ///      Verifica: `e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1` via EIP-2537.
    function verifyProofEnvelope(
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (
            proofEnvelope.length != STRUCTURED_ENVELOPE_BYTES
                || publicInputs.length + 1 != icLength
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (
            bytes32 imageId,
            uint256[4] memory proofA,
            uint256[8] memory proofB,
            uint256[4] memory proofC
        ) = abi.decode(proofEnvelope, (bytes32, uint256[4], uint256[8], uint256[4]));

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Rejeita pontos identidade ou fora do corpo base F_p.
        if (
            !_isNonZeroG1InField(proofA) || !_isNonZeroG2InField(proofB)
                || !_isNonZeroG1InField(proofC)
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Valida todas as entradas públicas contra o módulo escalar F_r da BLS12-381.
        uint256 numInputs = publicInputs.length;
        for (uint256 i = 0; i < numInputs; i++) {
            if (uint256(publicInputs[i]) >= BLS12_381_SCALAR_FIELD) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
        }

        // Calcula vk_x = IC[0] + sum(publicInputs[i] * IC[i + 1]) via pré-compilados 0x0c (G1MSM) e 0x0b (G1ADD).
        (uint256[4] memory vkX, bool vkXOk) = _computeVkX(publicInputs);
        if (!vkXOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Nega A em G1: -A = (A.x, p - A.y).
        uint256[4] memory negA = _negateG1(proofA);

        // Constrói internamente o payload canônico de 4 pares (1536 bytes) e chama 0x0f (PAIRING_CHECK).
        bytes memory pairingInput = _buildPairingPayload(negA, proofB, vkX, proofC);
        bool callOk;
        uint256 returnSize;
        uint256 resultWord;
        address pairingPrecompile = EIP2537_PAIRING_PRECOMPILE;
        assembly {
            callOk := staticcall(
                gas(),
                pairingPrecompile,
                add(pairingInput, 0x20),
                mload(pairingInput),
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

    function _computeVkX(bytes32[] calldata publicInputs)
        internal
        view
        returns (uint256[4] memory vkX, bool ok)
    {
        uint256 numInputs = publicInputs.length;
        // Cada par da MSM EIP-2537 (0x0c) tem 160 bytes: G1 (128B) || scalar (32B).
        bytes memory msmInput = new bytes(numInputs * 160);
        for (uint256 i = 0; i < numInputs; i++) {
            uint256[4] storage icPt = _ic[i + 1];
            uint256 p0 = icPt[0];
            uint256 p1 = icPt[1];
            uint256 p2 = icPt[2];
            uint256 p3 = icPt[3];
            uint256 scalar = uint256(publicInputs[i]);
            uint256 offset = i * 160;
            assembly {
                let dst := add(add(msmInput, 0x20), offset)
                mstore(dst, p0)
                mstore(add(dst, 0x20), p1)
                mstore(add(dst, 0x40), p2)
                mstore(add(dst, 0x60), p3)
                mstore(add(dst, 0x80), scalar)
            }
        }

        uint256[4] memory msmOut;
        address g1Msm = EIP2537_G1MSM_PRECOMPILE;
        bool msmOk;
        uint256 msmRetSize;
        assembly {
            msmOk := staticcall(gas(), g1Msm, add(msmInput, 0x20), mload(msmInput), msmOut, 0x80)
            msmRetSize := returndatasize()
        }
        if (!msmOk || msmRetSize != 128) {
            return (vkX, false);
        }

        // Soma IC[0] + msmOut via pré-compilado 0x0b (BLS12_G1ADD: 256B -> 128B).
        uint256[8] memory addInput;
        uint256[4] storage ic0 = _ic[0];
        addInput[0] = ic0[0];
        addInput[1] = ic0[1];
        addInput[2] = ic0[2];
        addInput[3] = ic0[3];
        addInput[4] = msmOut[0];
        addInput[5] = msmOut[1];
        addInput[6] = msmOut[2];
        addInput[7] = msmOut[3];

        address g1Add = EIP2537_G1ADD_PRECOMPILE;
        bool addOk;
        uint256 addRetSize;
        assembly {
            addOk := staticcall(gas(), g1Add, addInput, 0x100, vkX, 0x80)
            addRetSize := returndatasize()
        }
        if (!addOk || addRetSize != 128) {
            return (vkX, false);
        }

        return (vkX, true);
    }

    function _buildPairingPayload(
        uint256[4] memory negA,
        uint256[8] memory proofB,
        uint256[4] memory vkX,
        uint256[4] memory proofC
    ) internal view returns (bytes memory payload) {
        payload = new bytes(1536);
        uint256[4] memory alpha = [_alpha0, _alpha1, _alpha2, _alpha3];
        uint256[8] memory beta =
            [_beta0, _beta1, _beta2, _beta3, _beta4, _beta5, _beta6, _beta7];
        uint256[8] memory gamma =
            [_gamma0, _gamma1, _gamma2, _gamma3, _gamma4, _gamma5, _gamma6, _gamma7];
        uint256[8] memory delta =
            [_delta0, _delta1, _delta2, _delta3, _delta4, _delta5, _delta6, _delta7];

        _writePair(payload, 0, negA, proofB);
        _writePair(payload, 384, alpha, beta);
        _writePair(payload, 768, vkX, gamma);
        _writePair(payload, 1152, proofC, delta);
    }

    function _writePair(
        bytes memory dst,
        uint256 offset,
        uint256[4] memory g1,
        uint256[8] memory g2
    ) internal pure {
        assembly {
            let ptr := add(add(dst, 0x20), offset)
            mstore(ptr, mload(g1))
            mstore(add(ptr, 0x20), mload(add(g1, 0x20)))
            mstore(add(ptr, 0x40), mload(add(g1, 0x40)))
            mstore(add(ptr, 0x60), mload(add(g1, 0x60)))

            mstore(add(ptr, 0x80), mload(g2))
            mstore(add(ptr, 0xa0), mload(add(g2, 0x20)))
            mstore(add(ptr, 0xc0), mload(add(g2, 0x40)))
            mstore(add(ptr, 0xe0), mload(add(g2, 0x60)))
            mstore(add(ptr, 0x100), mload(add(g2, 0x80)))
            mstore(add(ptr, 0x120), mload(add(g2, 0xa0)))
            mstore(add(ptr, 0x140), mload(add(g2, 0xc0)))
            mstore(add(ptr, 0x160), mload(add(g2, 0xe0)))
        }
    }

    // -------------------------------------------------------------------------
    // Aritmética F_p / F_p2 (BLS12-381) e validação estrita de curva
    // -------------------------------------------------------------------------

    function _isValidFp(uint256 hi, uint256 lo) internal pure returns (bool) {
        return hi < BLS12_381_FP_HI || (hi == BLS12_381_FP_HI && lo < BLS12_381_FP_LO);
    }

    function _isNonZeroG1InField(uint256[4] memory p) internal pure returns (bool) {
        if ((p[0] | p[1] | p[2] | p[3]) == 0) return false;
        return _isValidFp(p[0], p[1]) && _isValidFp(p[2], p[3]);
    }

    function _isNonZeroG2InField(uint256[8] memory p) internal pure returns (bool) {
        if ((p[0] | p[1] | p[2] | p[3] | p[4] | p[5] | p[6] | p[7]) == 0) return false;
        return _isValidFp(p[0], p[1]) && _isValidFp(p[2], p[3]) && _isValidFp(p[4], p[5])
            && _isValidFp(p[6], p[7]);
    }

    function _g2Equal(uint256[8] memory a, uint256[8] memory b) internal pure returns (bool) {
        for (uint256 i = 0; i < 8; i++) {
            if (a[i] != b[i]) return false;
        }
        return true;
    }

    function _negateG1(uint256[4] memory p) internal pure returns (uint256[4] memory out) {
        out[0] = p[0];
        out[1] = p[1];
        if (p[2] == 0 && p[3] == 0) {
            return out;
        }
        unchecked {
            if (BLS12_381_FP_LO >= p[3]) {
                out[3] = BLS12_381_FP_LO - p[3];
                out[2] = BLS12_381_FP_HI - p[2];
            } else {
                out[3] = BLS12_381_FP_LO - p[3];
                out[2] = BLS12_381_FP_HI - p[2] - 1;
            }
        }
    }

    function _fpAdd(uint256 aHi, uint256 aLo, uint256 bHi, uint256 bLo)
        internal
        pure
        returns (uint256 rHi, uint256 rLo)
    {
        unchecked {
            rLo = aLo + bLo;
            uint256 carry = rLo < aLo ? 1 : 0;
            rHi = aHi + bHi + carry;
            if (rHi > BLS12_381_FP_HI || (rHi == BLS12_381_FP_HI && rLo >= BLS12_381_FP_LO)) {
                uint256 borrow = rLo < BLS12_381_FP_LO ? 1 : 0;
                rLo = rLo - BLS12_381_FP_LO;
                rHi = rHi - BLS12_381_FP_HI - borrow;
            }
        }
    }

    function _fpSub(uint256 aHi, uint256 aLo, uint256 bHi, uint256 bLo)
        internal
        pure
        returns (uint256 rHi, uint256 rLo)
    {
        unchecked {
            if (aHi > bHi || (aHi == bHi && aLo >= bLo)) {
                uint256 borrow = aLo < bLo ? 1 : 0;
                rLo = aLo - bLo;
                rHi = aHi - bHi - borrow;
            } else {
                // a + (p - b)
                uint256 pbBorrow = BLS12_381_FP_LO < bLo ? 1 : 0;
                uint256 pbLo = BLS12_381_FP_LO - bLo;
                uint256 pbHi = BLS12_381_FP_HI - bHi - pbBorrow;
                rLo = aLo + pbLo;
                uint256 carry = rLo < aLo ? 1 : 0;
                rHi = aHi + pbHi + carry;
            }
        }
    }

    function _fpDiv2(uint256 aHi, uint256 aLo) internal pure returns (uint256 rHi, uint256 rLo) {
        unchecked {
            uint256 sHi = aHi;
            uint256 sLo = aLo;
            if ((sLo & 1) == 1) {
                sLo = sLo + BLS12_381_FP_LO;
                uint256 carry = sLo < aLo ? 1 : 0;
                sHi = sHi + BLS12_381_FP_HI + carry;
            }
            rLo = (sLo >> 1) | (sHi << 255);
            rHi = sHi >> 1;
        }
    }

    function _fpSquare(uint256 aHi, uint256 aLo)
        internal
        view
        returns (uint256 rHi, uint256 rLo, bool ok)
    {
        // Pré-compilado 0x05 (modexp): baseLen=64, expLen=32, modLen=64, base=a, exp=2, mod=p.
        bytes memory input = new bytes(256);
        uint256 fpHi = BLS12_381_FP_HI;
        uint256 fpLo = BLS12_381_FP_LO;
        assembly {
            let ptr := add(input, 0x20)
            mstore(ptr, 64)
            mstore(add(ptr, 0x20), 32)
            mstore(add(ptr, 0x40), 64)
            mstore(add(ptr, 0x60), aHi)
            mstore(add(ptr, 0x80), aLo)
            mstore(add(ptr, 0xa0), 2)
            mstore(add(ptr, 0xc0), fpHi)
            mstore(add(ptr, 0xe0), fpLo)
        }
        uint256[2] memory out;
        assembly {
            ok := staticcall(gas(), 0x05, add(input, 0x20), 256, out, 64)
        }
        return (out[0], out[1], ok);
    }

    function _fpMul(uint256 aHi, uint256 aLo, uint256 bHi, uint256 bLo)
        internal
        view
        returns (uint256 rHi, uint256 rLo, bool ok)
    {
        (uint256 abHi, uint256 abLo) = _fpAdd(aHi, aLo, bHi, bLo);
        (uint256 abSqHi, uint256 abSqLo, bool ok1) = _fpSquare(abHi, abLo);
        (uint256 aSqHi, uint256 aSqLo, bool ok2) = _fpSquare(aHi, aLo);
        (uint256 bSqHi, uint256 bSqLo, bool ok3) = _fpSquare(bHi, bLo);
        if (!ok1 || !ok2 || !ok3) return (0, 0, false);
        (uint256 diffHi, uint256 diffLo) = _fpSub(abSqHi, abSqLo, aSqHi, aSqLo);
        (diffHi, diffLo) = _fpSub(diffHi, diffLo, bSqHi, bSqLo);
        (rHi, rLo) = _fpDiv2(diffHi, diffLo);
        return (rHi, rLo, true);
    }

    /// @dev Valida que ponto G1 não é identidade, está em F_p e satisfaz y^2 == x^3 + 4 (mod p).
    function _isValidG1OnCurve(uint256[4] memory p) internal view returns (bool) {
        if (!_isNonZeroG1InField(p)) return false;
        (uint256 y2Hi, uint256 y2Lo, bool ok1) = _fpSquare(p[2], p[3]);
        (uint256 x2Hi, uint256 x2Lo, bool ok2) = _fpSquare(p[0], p[1]);
        (uint256 x3Hi, uint256 x3Lo, bool ok3) = _fpMul(x2Hi, x2Lo, p[0], p[1]);
        if (!ok1 || !ok2 || !ok3) return false;
        (uint256 rhsHi, uint256 rhsLo) = _fpAdd(x3Hi, x3Lo, 0, 4);
        return y2Hi == rhsHi && y2Lo == rhsLo;
    }

    /// @dev Valida que ponto G2 não é identidade, está em F_p2 e satisfaz y^2 == x^3 + 4(1 + u) (mod p).
    function _isValidG2OnCurve(uint256[8] memory p) internal view returns (bool) {
        if (!_isNonZeroG2InField(p)) return false;
        (uint256 y2c0Hi, uint256 y2c0Lo, uint256 y2c1Hi, uint256 y2c1Lo, bool okY) =
            _fp2Square(p[4], p[5], p[6], p[7]);
        (uint256 x2c0Hi, uint256 x2c0Lo, uint256 x2c1Hi, uint256 x2c1Lo, bool okX2) =
            _fp2Square(p[0], p[1], p[2], p[3]);
        if (!okY || !okX2) return false;
        (uint256 x3c0Hi, uint256 x3c0Lo, uint256 x3c1Hi, uint256 x3c1Lo, bool okX3) =
            _fp2Mul(x2c0Hi, x2c0Lo, x2c1Hi, x2c1Lo, p[0], p[1], p[2], p[3]);
        if (!okX3) return false;
        (uint256 rhsc0Hi, uint256 rhsc0Lo) = _fpAdd(x3c0Hi, x3c0Lo, 0, 4);
        (uint256 rhsc1Hi, uint256 rhsc1Lo) = _fpAdd(x3c1Hi, x3c1Lo, 0, 4);
        return y2c0Hi == rhsc0Hi && y2c0Lo == rhsc0Lo && y2c1Hi == rhsc1Hi && y2c1Lo == rhsc1Lo;
    }

    function _fp2Square(uint256 a0Hi, uint256 a0Lo, uint256 a1Hi, uint256 a1Lo)
        internal
        view
        returns (uint256 c0Hi, uint256 c0Lo, uint256 c1Hi, uint256 c1Lo, bool ok)
    {
        (uint256 a0SqHi, uint256 a0SqLo, bool ok1) = _fpSquare(a0Hi, a0Lo);
        (uint256 a1SqHi, uint256 a1SqLo, bool ok2) = _fpSquare(a1Hi, a1Lo);
        (uint256 prodHi, uint256 prodLo, bool ok3) = _fpMul(a0Hi, a0Lo, a1Hi, a1Lo);
        if (!ok1 || !ok2 || !ok3) return (0, 0, 0, 0, false);
        (c0Hi, c0Lo) = _fpSub(a0SqHi, a0SqLo, a1SqHi, a1SqLo);
        (c1Hi, c1Lo) = _fpAdd(prodHi, prodLo, prodHi, prodLo);
        return (c0Hi, c0Lo, c1Hi, c1Lo, true);
    }

    function _fp2Mul(
        uint256 a0Hi,
        uint256 a0Lo,
        uint256 a1Hi,
        uint256 a1Lo,
        uint256 b0Hi,
        uint256 b0Lo,
        uint256 b1Hi,
        uint256 b1Lo
    )
        internal
        view
        returns (uint256 c0Hi, uint256 c0Lo, uint256 c1Hi, uint256 c1Lo, bool ok)
    {
        (uint256 a0b0Hi, uint256 a0b0Lo, bool ok1) = _fpMul(a0Hi, a0Lo, b0Hi, b0Lo);
        (uint256 a1b1Hi, uint256 a1b1Lo, bool ok2) = _fpMul(a1Hi, a1Lo, b1Hi, b1Lo);
        (uint256 a0b1Hi, uint256 a0b1Lo, bool ok3) = _fpMul(a0Hi, a0Lo, b1Hi, b1Lo);
        (uint256 a1b0Hi, uint256 a1b0Lo, bool ok4) = _fpMul(a1Hi, a1Lo, b0Hi, b0Lo);
        if (!ok1 || !ok2 || !ok3 || !ok4) return (0, 0, 0, 0, false);
        (c0Hi, c0Lo) = _fpSub(a0b0Hi, a0b0Lo, a1b1Hi, a1b1Lo);
        (c1Hi, c1Lo) = _fpAdd(a0b1Hi, a0b1Lo, a1b0Hi, a1b0Lo);
        return (c0Hi, c0Lo, c1Hi, c1Lo, true);
    }
}
