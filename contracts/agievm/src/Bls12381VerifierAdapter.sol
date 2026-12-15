// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Verificador Groth16 completo sobre BLS12-381 (~128 bits de segurança) com chave de
///         verificação fixada por governança, usando os pré-compilados EIP-2537:
///         `0x0b` (BLS12_G1ADD), `0x0c` (BLS12_G1MSM) e `0x0f` (BLS12_PAIRING_CHECK).
/// @dev Verifica a equação Groth16 completa:
///      `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`
///      onde `vk_x = IC[0] + sum_i (publicInputs[i] * IC[i + 1])`.
///      Opera estritamente em modo fail-closed diante de VK não configurada, escalares >= r,
///      coordenadas >= p, pontos degenerados ou falha de pré-compilado.
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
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

    error Unauthorized();
    error InvalidVerifyingKey();

    event VerifyingKeyUpdated(bytes32 indexed vkHash, uint256 publicInputCount, address indexed updatedBy);

    /// @notice Autoridade de governança responsável por fixar/rotacionar a chave de verificação.
    address public immutable governance;

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    /// @notice Endereços efetivos dos pré-compilados EIP-2537 (padrão 0x0b, 0x0c, 0x0f).
    address public immutable g1AddPrecompile;
    address public immutable g1MsmPrecompile;
    address public immutable pairingPrecompile;

    bool public vkConfigured;
    bytes32 public verifyingKeyHash;
    uint256 public publicInputCount;

    bytes private _alpha1;
    bytes private _beta2;
    bytes private _gamma2;
    bytes private _delta2;
    bytes[] private _ic;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(
        address governance_,
        bytes32 pinnedImageId_,
        address g1AddPrecompile_,
        address g1MsmPrecompile_,
        address pairingPrecompile_
    ) {
        if (governance_ == address(0)) revert Unauthorized();
        if (pinnedImageId_ == bytes32(0)) revert InvalidVerifyingKey();
        governance = governance_;
        pinnedImageId = pinnedImageId_;
        g1AddPrecompile = g1AddPrecompile_ == address(0) ? EIP2537_G1ADD_PRECOMPILE : g1AddPrecompile_;
        g1MsmPrecompile = g1MsmPrecompile_ == address(0) ? EIP2537_G1MSM_PRECOMPILE : g1MsmPrecompile_;
        pairingPrecompile = pairingPrecompile_ == address(0) ? EIP2537_PAIRING_PRECOMPILE : pairingPrecompile_;
    }

    /// @notice Configura ou rotaciona a chave de verificação Groth16 BLS12-381 sob governança.
    /// @param alpha1 Ponto G1 alpha (128 bytes EIP-2537).
    /// @param beta2 Ponto G2 beta (256 bytes EIP-2537).
    /// @param gamma2 Ponto G2 gamma (256 bytes EIP-2537).
    /// @param delta2 Ponto G2 delta (256 bytes EIP-2537).
    /// @param ic Vetor de pontos G1 IC[0..n] (cada um com 128 bytes EIP-2537, mínimo 2 pontos).
    function setVerifyingKey(
        bytes calldata alpha1,
        bytes calldata beta2,
        bytes calldata gamma2,
        bytes calldata delta2,
        bytes[] calldata ic
    ) external onlyGovernance {
        if (ic.length < 2) revert InvalidVerifyingKey();
        if (!_isValidG1Calldata(alpha1)) revert InvalidVerifyingKey();
        if (!_isValidG2Calldata(beta2)) revert InvalidVerifyingKey();
        if (!_isValidG2Calldata(gamma2)) revert InvalidVerifyingKey();
        if (!_isValidG2Calldata(delta2)) revert InvalidVerifyingKey();
        for (uint256 i = 0; i < ic.length; i++) {
            if (!_isValidG1Calldata(ic[i])) revert InvalidVerifyingKey();
        }

        _alpha1 = alpha1;
        _beta2 = beta2;
        _gamma2 = gamma2;
        _delta2 = delta2;
        delete _ic;
        for (uint256 i = 0; i < ic.length; i++) {
            _ic.push(ic[i]);
        }

        publicInputCount = ic.length - 1;
        vkConfigured = true;
        bytes32 vkHash = keccak256(abi.encode(pinnedImageId, alpha1, beta2, gamma2, delta2, ic));
        verifyingKeyHash = vkHash;
        emit VerifyingKeyUpdated(vkHash, publicInputCount, msg.sender);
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
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (!vkConfigured || publicInputs.length != publicInputCount || proofEnvelope.length < 640) {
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

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (!_isValidG1Memory(proofA) || !_isValidG2Memory(proofB) || !_isValidG1Memory(proofC)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        uint256 n = publicInputs.length;
        for (uint256 i = 0; i < n; i++) {
            if (uint256(publicInputs[i]) >= BLS12_381_R) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
        }

        // 1. Calcula msm = sum_{i=0}^{n-1} publicInputs[i] * IC[i + 1] via EIP-2537 0x0c (BLS12_G1MSM).
        bytes memory msmInput = new bytes(n * MSM_ENTRY_BYTES);
        for (uint256 i = 0; i < n; i++) {
            bytes memory icPoint = _ic[i + 1];
            uint256 offset = i * MSM_ENTRY_BYTES;
            _copyBytes(msmInput, offset, icPoint, G1_BYTES);
            bytes32 scalar = publicInputs[i];
            assembly {
                mstore(add(add(msmInput, 0x20), add(offset, 128)), scalar)
            }
        }

        (bytes memory msmResult, bool msmOk) = _callPrecompile(g1MsmPrecompile, msmInput, G1_BYTES);
        if (!msmOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 2. Calcula vk_x = IC[0] + msm via EIP-2537 0x0b (BLS12_G1ADD).
        bytes memory addInput = new bytes(2 * G1_BYTES);
        _copyBytes(addInput, 0, _ic[0], G1_BYTES);
        _copyBytes(addInput, G1_BYTES, msmResult, G1_BYTES);

        (bytes memory vkX, bool addOk) = _callPrecompile(g1AddPrecompile, addInput, G1_BYTES);
        if (!addOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 3. Nega A em G1: -A = (A.x, p - A.y).
        bytes memory negA = _negateG1(proofA);

        // 4. Monta os 4 pares EIP-2537 (1536 bytes): (-A, B), (alpha1, beta2), (vk_x, gamma2), (C, delta2).
        bytes memory pairingInput = new bytes(PAIRING_4_BYTES);
        _copyBytes(pairingInput, 0, negA, G1_BYTES);
        _copyBytes(pairingInput, 128, proofB, G2_BYTES);
        _copyBytes(pairingInput, 384, _alpha1, G1_BYTES);
        _copyBytes(pairingInput, 512, _beta2, G2_BYTES);
        _copyBytes(pairingInput, 768, vkX, G1_BYTES);
        _copyBytes(pairingInput, 896, _gamma2, G2_BYTES);
        _copyBytes(pairingInput, 1152, proofC, G1_BYTES);
        _copyBytes(pairingInput, 1280, _delta2, G2_BYTES);

        address target = pairingPrecompile;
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

    function _isValidG1Calldata(bytes calldata p) internal pure returns (bool) {
        if (p.length != G1_BYTES) return false;
        uint256 xHi;
        uint256 xLo;
        uint256 yHi;
        uint256 yLo;
        assembly {
            xHi := calldataload(p.offset)
            xLo := calldataload(add(p.offset, 0x20))
            yHi := calldataload(add(p.offset, 0x40))
            yLo := calldataload(add(p.offset, 0x60))
        }
        if ((xHi | xLo | yHi | yLo) == 0) return false;
        return _isCanonicalFp(xHi, xLo) && _isCanonicalFp(yHi, yLo);
    }

    function _isValidG2Calldata(bytes calldata p) internal pure returns (bool) {
        if (p.length != G2_BYTES) return false;
        uint256 orAll;
        for (uint256 i = 0; i < 4; i++) {
            uint256 hi;
            uint256 lo;
            uint256 offset = i * 64;
            assembly {
                hi := calldataload(add(p.offset, offset))
                lo := calldataload(add(p.offset, add(offset, 0x20)))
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
}
