// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Adaptador plugável `IProofSchemeVerifier` para provas Groth16 sobre BLS12-381
///         (~128 bits de segurança) utilizando os pré-compilados nativos Pectra EIP-2537
///         (`0x0b` G1ADD, `0x0c` G1MSM, `0x0e` G2MSM e `0x0f` PAIRING_CHECK) com chave de
///         verificação (`VerifyingKey`) fixada sob governança.
/// @dev Opera estritamente em modo fail-closed: exige VK configurada, valida coordenadas em `F_p`,
///      rejeita escalares fora de `F_r`, calcula `vk_x = IC[0] + sum(publicInputs[i] * IC[i+1])`
///      via `0x0c` + `0x0b` e verifica a equação Groth16 de 4 pares via `0x0f`:
///      `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
    /// @notice Endereços canônicos dos pré-compilados EIP-2537 (Pectra / Prague).
    address public constant EIP2537_G1ADD = address(0x0b);
    address public constant EIP2537_G1MSM = address(0x0c);
    address public constant EIP2537_G2MSM = address(0x0e);
    address public constant EIP2537_PAIRING_CHECK = address(0x0f);

    /// @notice Módulo do corpo base `F_p` da curva BLS12-381 dividido em (hi: 16B úteis, lo: 32B).
    uint256 internal constant BLS12_381_P_HI = 0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_P_LO = 0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    /// @notice Ordem do subgrupo escalar `F_r` da curva BLS12-381.
    uint256 public constant BLS12_381_SCALAR_FIELD = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// @notice Tamanho exato de um envelope Groth16 BLS12-381 codificado por ABI:
    ///         `abi.encode(bytes32 imageId, uint256[4] a, uint256[8] b, uint256[4] c)` = 544 bytes.
    uint256 internal constant PROOF_ENVELOPE_BYTES = 544;

    error Unauthorized();
    error ZeroAddress();
    error InvalidVerifyingKey();

    event VerifyingKeyUpdated(bytes32 indexed vkHash, uint256 icLength, address indexed updatedBy);

    /// @notice Endereço de governança autorizado a fixar e rotacionar a chave de verificação.
    address public immutable governance;

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    /// @notice Indica se uma chave de verificação válida foi fixada pela governança.
    bool public vkConfigured;

    /// @notice Resumo Keccak-256 da chave de verificação ativa.
    bytes32 public verifyingKeyHash;

    uint256[4] private _vkAlpha1;
    uint256[8] private _vkBeta2;
    uint256[8] private _vkGamma2;
    uint256[8] private _vkDelta2;
    uint256[4][] private _vkIc;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, bytes32 pinnedImageId_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
        pinnedImageId = pinnedImageId_;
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
    /// @dev `proofEnvelope` é codificado como `abi.encode(bytes32 imageId, uint256[4] a, uint256[8] b, uint256[4] c)`.
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (!vkConfigured) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        uint256 nInputs = publicInputs.length;
        if (nInputs == 0 || nInputs + 1 != _vkIc.length || proofEnvelope.length != PROOF_ENVELOPE_BYTES) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (bytes32 imageId, uint256[4] memory a, uint256[8] memory b, uint256[4] memory c) =
            abi.decode(proofEnvelope, (bytes32, uint256[4], uint256[8], uint256[4]));

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Valida coordenadas canônicas de A, B e C em F_p e rejeita ponto no infinito.
        if (!_isValidG1Memory(a) || !_isValidG2Memory(b) || !_isValidG1Memory(c)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Monta entrada para EIP-2537 G1MSM (0x0c): k * 160 bytes = (IC[i+1] (128B) || scalar (32B)).
        bytes memory msmInput = new bytes(nInputs * 160);
        for (uint256 i = 0; i < nInputs; i++) {
            uint256 scalar = uint256(publicInputs[i]);
            if (scalar >= BLS12_381_SCALAR_FIELD) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
            uint256[4] memory icPoint = _vkIc[i + 1];
            uint256 offset = i * 160;
            assembly {
                let dst := add(add(msmInput, 0x20), offset)
                mstore(dst, mload(icPoint))
                mstore(add(dst, 0x20), mload(add(icPoint, 0x20)))
                mstore(add(dst, 0x40), mload(add(icPoint, 0x40)))
                mstore(add(dst, 0x60), mload(add(icPoint, 0x60)))
                mstore(add(dst, 0x80), scalar)
            }
        }

        (uint256[4] memory msmSum, bool msmOk) = _blsG1Msm(msmInput);
        if (!msmOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Calcula vk_x = IC[0] + sum(publicInputs[i] * IC[i+1]) via EIP-2537 G1ADD (0x0b).
        uint256[4] memory ic0 = _vkIc[0];
        (uint256[4] memory vkX, bool addOk) = _blsG1Add(ic0, msmSum);
        if (!addOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Nega A em G1: -A = (A.x, p - A.y).
        uint256[4] memory negA = _negateG1(a);

        // Monta os 4 pares (4 * 384 = 1536 bytes) para EIP-2537 PAIRING_CHECK (0x0f):
        // e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1.
        bytes memory pairingInput = new bytes(1536);
        _writePair(pairingInput, 0, negA, b);
        _writePair(pairingInput, 384, _vkAlpha1, _vkBeta2);
        _writePair(pairingInput, 768, vkX, _vkGamma2);
        _writePair(pairingInput, 1152, c, _vkDelta2);

        bool callOk;
        uint256 returnSize;
        uint256 resultWord;
        assembly {
            callOk := staticcall(gas(), 0x0f, add(pairingInput, 0x20), 1536, 0x00, 0x20)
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

    function _isCanonicalFp(uint256 hi, uint256 lo) internal pure returns (bool) {
        return hi < BLS12_381_P_HI || (hi == BLS12_381_P_HI && lo < BLS12_381_P_LO);
    }

    function _isValidG1Memory(uint256[4] memory p) internal pure returns (bool) {
        if (p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0) {
            return false;
        }
        return _isCanonicalFp(p[0], p[1]) && _isCanonicalFp(p[2], p[3]);
    }

    function _isValidG2Memory(uint256[8] memory p) internal pure returns (bool) {
        if (p[0] == 0 && p[1] == 0 && p[2] == 0 && p[3] == 0 && p[4] == 0 && p[5] == 0 && p[6] == 0 && p[7] == 0) {
            return false;
        }
        return _isCanonicalFp(p[0], p[1]) && _isCanonicalFp(p[2], p[3]) && _isCanonicalFp(p[4], p[5])
            && _isCanonicalFp(p[6], p[7]);
    }

    function _isValidG1InSubgroup(uint256[4] calldata p) internal view returns (bool) {
        uint256[4] memory pm = p;
        if (!_isValidG1Memory(pm)) {
            return false;
        }
        bytes memory input = new bytes(160);
        assembly {
            let dst := add(input, 0x20)
            mstore(dst, mload(pm))
            mstore(add(dst, 0x20), mload(add(pm, 0x20)))
            mstore(add(dst, 0x40), mload(add(pm, 0x40)))
            mstore(add(dst, 0x60), mload(add(pm, 0x60)))
            mstore(add(dst, 0x80), 1)
        }
        (, bool ok) = _blsG1Msm(input);
        return ok;
    }

    function _isValidG2InSubgroup(uint256[8] calldata p) internal view returns (bool) {
        uint256[8] memory pm = p;
        if (!_isValidG2Memory(pm)) {
            return false;
        }
        bytes memory input = new bytes(288);
        assembly {
            let dst := add(input, 0x20)
            mstore(dst, mload(pm))
            mstore(add(dst, 0x20), mload(add(pm, 0x20)))
            mstore(add(dst, 0x40), mload(add(pm, 0x40)))
            mstore(add(dst, 0x60), mload(add(pm, 0x60)))
            mstore(add(dst, 0x80), mload(add(pm, 0x80)))
            mstore(add(dst, 0xa0), mload(add(pm, 0xa0)))
            mstore(add(dst, 0xc0), mload(add(pm, 0xc0)))
            mstore(add(dst, 0xe0), mload(add(pm, 0xe0)))
            mstore(add(dst, 0x100), 1)
        }
        bytes memory out = new bytes(256);
        bool ok;
        uint256 retSize;
        assembly {
            ok := staticcall(gas(), 0x0e, add(input, 0x20), 288, add(out, 0x20), 256)
            retSize := returndatasize()
        }
        return ok && retSize == 256;
    }

    function _negateG1(uint256[4] memory p) internal pure returns (uint256[4] memory neg) {
        neg[0] = p[0];
        neg[1] = p[1];
        if (p[2] == 0 && p[3] == 0) {
            return neg;
        }
        unchecked {
            if (BLS12_381_P_LO >= p[3]) {
                neg[3] = BLS12_381_P_LO - p[3];
                neg[2] = BLS12_381_P_HI - p[2];
            } else {
                neg[3] = (type(uint256).max - p[3]) + BLS12_381_P_LO + 1;
                neg[2] = BLS12_381_P_HI - p[2] - 1;
            }
        }
    }

    function _blsG1Add(uint256[4] memory p1, uint256[4] memory p2)
        internal
        view
        returns (uint256[4] memory out, bool ok)
    {
        uint256[8] memory input;
        input[0] = p1[0];
        input[1] = p1[1];
        input[2] = p1[2];
        input[3] = p1[3];
        input[4] = p2[0];
        input[5] = p2[1];
        input[6] = p2[2];
        input[7] = p2[3];

        uint256 retSize;
        assembly {
            ok := staticcall(gas(), 0x0b, input, 256, out, 128)
            retSize := returndatasize()
        }
        ok = ok && retSize == 128;
    }

    function _blsG1Msm(bytes memory input) internal view returns (uint256[4] memory out, bool ok) {
        uint256 retSize;
        assembly {
            ok := staticcall(gas(), 0x0c, add(input, 0x20), mload(input), out, 128)
            retSize := returndatasize()
        }
        ok = ok && retSize == 128;
    }

    function _writePair(bytes memory buf, uint256 offset, uint256[4] memory g1, uint256[8] memory g2) internal pure {
        assembly {
            let dst := add(add(buf, 0x20), offset)
            mstore(dst, mload(g1))
            mstore(add(dst, 0x20), mload(add(g1, 0x20)))
            mstore(add(dst, 0x40), mload(add(g1, 0x40)))
            mstore(add(dst, 0x60), mload(add(g1, 0x60)))
            mstore(add(dst, 0x80), mload(g2))
            mstore(add(dst, 0xa0), mload(add(g2, 0x20)))
            mstore(add(dst, 0xc0), mload(add(g2, 0x40)))
            mstore(add(dst, 0xe0), mload(add(g2, 0x60)))
            mstore(add(dst, 0x100), mload(add(g2, 0x80)))
            mstore(add(dst, 0x120), mload(add(g2, 0xa0)))
            mstore(add(dst, 0x140), mload(add(g2, 0xc0)))
            mstore(add(dst, 0x160), mload(add(g2, 0xe0)))
        }
    }
}
