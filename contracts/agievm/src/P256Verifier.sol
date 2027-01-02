// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IPqcTransitionAware, PqcTransitionPolicy} from "./IPqcTransitionPolicy.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title P256Verifier
/// @notice Verificador secp256r1 / P-256 (Stage 3) com precompilado RIP-7212 (0x0100) e fallback em Solidity puro.
/// @dev Exige normalização low-s (0 < s <= N/2), validação de ponto na curva e codificação canônica (hash, r, s, x, y).
///      Classificado como verificador clássico legado na janela de transição PQC (corte 2028-01-01).
contract P256Verifier is ISignatureVerifier, IPqcTransitionAware {
    /// @notice Endereço canônico do precompilado RIP-7212 (secp256r1).
    address public constant RIP7212_PRECOMPILE = address(0x0100);

    /// @inheritdoc IPqcTransitionAware
    function isClassicalLegacyVerifier() external pure override returns (bool) {
        return true;
    }

    /// @inheritdoc IPqcTransitionAware
    function pqcCutoffTimestamp() external pure override returns (uint64) {
        return PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP;
    }

    /// @inheritdoc IPqcTransitionAware
    function pqcTransitionStatus(uint64 evaluationTimestamp) external pure override returns (uint8) {
        if (evaluationTimestamp >= PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP) {
            return PqcTransitionPolicy.STATUS_DISALLOWED_POST_CUTOFF;
        }
        return PqcTransitionPolicy.STATUS_LEGACY_DEPRECATED;
    }

    // Parâmetros da curva NIST P-256 (secp256r1).
    uint256 internal constant P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant A = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC;
    uint256 internal constant B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;
    uint256 internal constant N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant HALF_N = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;
    uint256 internal constant GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296;
    uint256 internal constant GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5;

    /// @inheritdoc ISignatureVerifier
    function verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme != ReasonCodes.SCHEME_P256_SECP256R1) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        // Assinatura canônica: r (32 bytes) || s (32 bytes); chave pública: x (32 bytes) || y (32 bytes).
        if (signature.length != 64 || pubkey.length != 64) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        uint256 r;
        uint256 s;
        uint256 x;
        uint256 y;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 32))
            x := calldataload(pubkey.offset)
            y := calldataload(add(pubkey.offset, 32))
        }

        // Normalização obrigatória de low-s (impede maleabilidade) e validação de domínio/curva.
        if (r == 0 || r >= N || s == 0 || s > HALF_N) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }
        if (!_isOnCurve(x, y)) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // 1. Tenta o precompilado RIP-7212 em 0x0100 com codificação canônica (hash, r, s, x, y).
        (bool precompileHit, bool precompileValid) = _tryRip7212(messageHash, r, s, x, y);
        if (precompileHit) {
            if (precompileValid) {
                return (true, ReasonCodes.APPROVED);
            }
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // 2. Fallback em Solidity puro quando 0x0100 retorna bytes vazios (ausente na cadeia).
        if (_verifyPureSolidity(uint256(messageHash), r, s, x, y)) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// @notice Verifica diretamente via fallback em Solidity puro (útil para auditoria e testes).
    function verifyPureSolidity(bytes32 messageHash, uint256 r, uint256 s, uint256 x, uint256 y)
        external
        view
        returns (bool)
    {
        if (r == 0 || r >= N || s == 0 || s > HALF_N) {
            return false;
        }
        if (!_isOnCurve(x, y)) {
            return false;
        }
        return _verifyPureSolidity(uint256(messageHash), r, s, x, y);
    }

    function _tryRip7212(bytes32 messageHash, uint256 r, uint256 s, uint256 x, uint256 y)
        private
        view
        returns (bool hasOutput, bool valid)
    {
        bytes memory input = abi.encode(messageHash, r, s, x, y);
        bool success;
        uint256 returnSize;
        uint256 resultWord = 0;

        assembly {
            success := staticcall(gas(), 0x0100, add(input, 0x20), 0xa0, 0x00, 0x20)
            returnSize := returndatasize()
            if iszero(lt(returnSize, 0x20)) {
                resultWord := mload(0x00)
            }
        }

        if (success && returnSize == 32) {
            return (true, resultWord == 1);
        }

        return (false, false);
    }

    function _isOnCurve(uint256 x, uint256 y) private pure returns (bool) {
        if (x >= P || y >= P) {
            return false;
        }
        if (x == 0 && y == 0) {
            return false;
        }
        uint256 lhs = mulmod(y, y, P);
        uint256 x2 = mulmod(x, x, P);
        uint256 x3 = mulmod(x2, x, P);
        uint256 ax = mulmod(A, x, P);
        uint256 rhs = addmod(addmod(x3, ax, P), B, P);
        return lhs == rhs;
    }

    function _verifyPureSolidity(uint256 hashVal, uint256 r, uint256 s, uint256 x, uint256 y)
        private
        view
        returns (bool)
    {
        uint256 sInv = _modInv(s, N);
        uint256 u1 = mulmod(hashVal % N, sInv, N);
        uint256 u2 = mulmod(r, sInv, N);

        (uint256 rx, uint256 rz) = _shamirMulX(u1, u2, x, y);
        if (rz == 0) {
            return false;
        }

        uint256 zInv = _modInv(rz, P);
        uint256 zInv2 = mulmod(zInv, zInv, P);
        uint256 affineX = mulmod(rx, zInv2, P);
        return (affineX % N) == r;
    }

    /// @dev Calcula a coordenada X (em projetivo Jacobiano) de u1*G + u2*Q pelo truque de Shamir.
    function _shamirMulX(uint256 u1, uint256 u2, uint256 qx, uint256 qy) private view returns (uint256 rx, uint256 rz) {
        // Pré-calcula H = G + Q em coordenadas afins para permitir adição mista (Z = 1) no laço principal.
        (uint256 hxJ, uint256 hyJ, uint256 hzJ) = _jAddAffine(GX, GY, 1, qx, qy);
        uint256 hx = 0;
        uint256 hy = 0;
        bool hIsInf = (hzJ == 0);
        if (!hIsInf) {
            uint256 zInv = _modInv(hzJ, P);
            uint256 zInv2 = mulmod(zInv, zInv, P);
            uint256 zInv3 = mulmod(zInv2, zInv, P);
            hx = mulmod(hxJ, zInv2, P);
            hy = mulmod(hyJ, zInv3, P);
        }

        uint256 accX = 0;
        uint256 accY = 0;
        uint256 accZ = 0;

        for (uint256 i = 256; i > 0;) {
            unchecked {
                --i;
            }
            if (accZ != 0) {
                (accX, accY, accZ) = _jDouble(accX, accY, accZ);
            }
            uint256 bit1 = (u1 >> i) & 1;
            uint256 bit2 = (u2 >> i) & 1;

            if (bit1 == 1 && bit2 == 0) {
                (accX, accY, accZ) = _jAddAffine(accX, accY, accZ, GX, GY);
            } else if (bit1 == 0 && bit2 == 1) {
                (accX, accY, accZ) = _jAddAffine(accX, accY, accZ, qx, qy);
            } else if (bit1 == 1 && bit2 == 1 && !hIsInf) {
                (accX, accY, accZ) = _jAddAffine(accX, accY, accZ, hx, hy);
            }
        }

        return (accX, accZ);
    }

    function _jDouble(uint256 x, uint256 y, uint256 z) private pure returns (uint256 x3, uint256 y3, uint256 z3) {
        if (z == 0 || y == 0) {
            return (0, 0, 0);
        }

        uint256 zz = mulmod(z, z, P);
        uint256 yy = mulmod(y, y, P);
        uint256 s = mulmod(4, mulmod(x, yy, P), P);
        // Como a = -3 mod P na curva secp256r1: M = 3 * (X - Z^2) * (X + Z^2) mod P.
        uint256 m = mulmod(3, mulmod(addmod(x, P - zz, P), addmod(x, zz, P), P), P);

        x3 = addmod(mulmod(m, m, P), P - mulmod(2, s, P), P);
        y3 = addmod(mulmod(m, addmod(s, P - x3, P), P), P - mulmod(8, mulmod(yy, yy, P), P), P);
        z3 = mulmod(2, mulmod(y, z, P), P);
    }

    function _jAddAffine(uint256 x1, uint256 y1, uint256 z1, uint256 x2, uint256 y2)
        private
        pure
        returns (uint256 x3, uint256 y3, uint256 z3)
    {
        if (z1 == 0) {
            return (x2, y2, 1);
        }

        uint256 z1z1 = mulmod(z1, z1, P);
        uint256 u2 = mulmod(x2, z1z1, P);
        uint256 s2 = mulmod(y2, mulmod(z1, z1z1, P), P);

        uint256 h = addmod(u2, P - x1, P);
        uint256 r = addmod(s2, P - y1, P);

        if (h == 0) {
            if (r == 0) {
                return _jDouble(x1, y1, z1);
            }
            return (0, 0, 0);
        }

        uint256 hh = mulmod(h, h, P);
        uint256 hhh = mulmod(h, hh, P);
        uint256 v = mulmod(x1, hh, P);

        x3 = addmod(addmod(mulmod(r, r, P), P - hhh, P), P - mulmod(2, v, P), P);
        y3 = addmod(mulmod(r, addmod(v, P - x3, P), P), P - mulmod(y1, hhh, P), P);
        z3 = mulmod(h, z1, P);
    }

    /// @dev Inverso modular a^(m-2) mod m via precompilado EVM modexp (0x05) para módulo primo m.
    function _modInv(uint256 a, uint256 m) private view returns (uint256 inv) {
        uint256 exponent = m - 2;
        bool success;
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), 0x20)
            mstore(add(ptr, 0x40), 0x20)
            mstore(add(ptr, 0x60), a)
            mstore(add(ptr, 0x80), exponent)
            mstore(add(ptr, 0xa0), m)
            success := staticcall(gas(), 0x05, ptr, 0xc0, 0x00, 0x20)
            inv := mload(0x00)
        }
        require(success, "MODEXP_FAILED");
    }
}
