// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title Bls12381VerifierAdapter
/// @notice Verificador nativo Groth16 sobre BLS12-381 (~128 bits de segurança) utilizando os
///         pré-compilados canônicos EIP-2537 da EVM Pectra/Prague:
///         `0x0b` (`BLS12_G1ADD`), `0x0c` (`BLS12_G1MSM`) e `0x0f` (`BLS12_PAIRING_CHECK`).
/// @dev Exige uma `VerifyingKey` fixada por governança, valida canonicidade estrita das
///      entradas públicas no campo escalar `Fr`, vincula `publicInputs` via `G1MSM + G1ADD`
///      e verifica a equação de 4 pares:
///      `e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1`.
contract Bls12381VerifierAdapter is IProofSchemeVerifier {
    error Unauthorized();
    error ZeroAddress();
    error InvalidVerifyingKey();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event VerifyingKeyUpdated(bytes32 indexed vkHash, uint256 icLength);

    /// @notice Endereços canônicos dos pré-compilados EIP-2537 em Pectra/Prague.
    address public constant EIP2537_G1_ADD = address(0x0b);
    address public constant EIP2537_G1_MSM = address(0x0c);
    address public constant EIP2537_PAIRING_CHECK = address(0x0f);

    /// @notice Ordem do subgrupo escalar `Fr` da curva BLS12-381.
    uint256 public constant BLS12_381_R =
        0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001;

    /// @notice Módulo do corpo base `Fp` da curva BLS12-381 dividido em (hi: 128 bits, lo: 256 bits).
    uint256 internal constant BLS12_381_P_HI =
        0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 internal constant BLS12_381_P_LO =
        0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    uint256 internal constant G1_BYTES = 128;
    uint256 internal constant G2_BYTES = 256;
    uint256 internal constant G1_MSM_PAIR_BYTES = 160;
    uint256 internal constant PAIRING_4_BYTES = 1536;

    /// @notice Identificador de imagem / circuito fixado para este verificador BLS12-381.
    bytes32 public immutable pinnedImageId;

    /// @notice Autoridade de governança responsável por fixar a `VerifyingKey`.
    address public governance;

    /// @notice Indica se uma `VerifyingKey` válida já foi fixada por governança.
    bool public vkConfigured;

    bytes private _vkAlpha1;
    bytes private _vkBeta2;
    bytes private _vkGamma2;
    bytes private _vkDelta2;
    bytes[] private _vkIc;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, bytes32 pinnedImageId_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
        pinnedImageId = pinnedImageId_;
    }

    /// @notice Transfere a autoridade de governança do adaptador BLS12-381.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Fixa a chave de verificação Groth16 BLS12-381 no formato EIP-2537 (G1: 128B, G2: 256B).
    function setVerifyingKey(
        bytes calldata alpha1,
        bytes calldata beta2,
        bytes calldata gamma2,
        bytes calldata delta2,
        bytes[] calldata ic
    ) external onlyGovernance {
        if (
            alpha1.length != G1_BYTES || beta2.length != G2_BYTES || gamma2.length != G2_BYTES
                || delta2.length != G2_BYTES || ic.length < 2
        ) {
            revert InvalidVerifyingKey();
        }
        if (_isZeroBytes(alpha1) || _isZeroBytes(beta2) || _isZeroBytes(gamma2) || _isZeroBytes(delta2)) {
            revert InvalidVerifyingKey();
        }

        delete _vkIc;
        for (uint256 i = 0; i < ic.length; i++) {
            if (ic[i].length != G1_BYTES || _isZeroBytes(ic[i])) {
                revert InvalidVerifyingKey();
            }
            _vkIc.push(ic[i]);
        }

        _vkAlpha1 = alpha1;
        _vkBeta2 = beta2;
        _vkGamma2 = gamma2;
        _vkDelta2 = delta2;
        vkConfigured = true;

        emit VerifyingKeyUpdated(keccak256(abi.encode(alpha1, beta2, gamma2, delta2, ic)), ic.length);
    }

    /// @notice Retorna o tamanho atual do vetor `IC` da chave de verificação fixada.
    function vkIcLength() external view returns (uint256) {
        return _vkIc.length;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` é codificado como `abi.encode(bytes32 imageId, bytes a, bytes b, bytes c)`
    ///      com `a` (128B G1), `b` (256B G2) e `c` (128B G1) no formato canônico EIP-2537.
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (!vkConfigured || publicInputs.length == 0 || publicInputs.length + 1 != _vkIc.length) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (proofEnvelope.length < 512) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Valida canonicidade estrita de todas as entradas públicas em Fr (< BLS12_381_R).
        for (uint256 i = 0; i < publicInputs.length; i++) {
            if (uint256(publicInputs[i]) >= BLS12_381_R) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
        }

        (bytes32 imageId, bytes memory a, bytes memory b, bytes memory c) =
            abi.decode(proofEnvelope, (bytes32, bytes, bytes, bytes));

        if (pinnedImageId != bytes32(0) && imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (a.length != G1_BYTES || b.length != G2_BYTES || c.length != G1_BYTES) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (_isZeroBytesMem(a) || _isZeroBytesMem(b) || _isZeroBytesMem(c)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 1. Nega o ponto A em Fp: -A = (A.x, P - A.y).
        (bool negOk, bytes memory negA) = _negateG1(a);
        if (!negOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 2. Calcula msmAcc = sum_{i=0}^{n-1} publicInputs[i] * IC[i+1] via EIP-2537 G1MSM (0x0c).
        bytes memory msmInput = new bytes(publicInputs.length * G1_MSM_PAIR_BYTES);
        for (uint256 i = 0; i < publicInputs.length; i++) {
            bytes memory icPoint = _vkIc[i + 1];
            uint256 baseOffset = i * G1_MSM_PAIR_BYTES;
            _copyBytes(msmInput, baseOffset, icPoint, 0, G1_BYTES);
            bytes32 scalar = publicInputs[i];
            assembly {
                mstore(add(add(msmInput, 0x20), add(baseOffset, 128)), scalar)
            }
        }

        (bool msmOk, bytes memory msmAcc) = _callPrecompile(EIP2537_G1_MSM, msmInput, G1_BYTES);
        if (!msmOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 3. Calcula vk_x = IC[0] + msmAcc via EIP-2537 G1ADD (0x0b).
        bytes memory addInput = new bytes(G1_BYTES * 2);
        bytes memory ic0 = _vkIc[0];
        _copyBytes(addInput, 0, ic0, 0, G1_BYTES);
        _copyBytes(addInput, G1_BYTES, msmAcc, 0, G1_BYTES);

        (bool addOk, bytes memory vkX) = _callPrecompile(EIP2537_G1_ADD, addInput, G1_BYTES);
        if (!addOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 4. Monta verificação de 4 pares via EIP-2537 PAIRING_CHECK (0x0f):
        //    e(-A, B) * e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2) == 1.
        bytes memory pairingInput = new bytes(PAIRING_4_BYTES);
        _copyBytes(pairingInput, 0, negA, 0, G1_BYTES);
        _copyBytes(pairingInput, 128, b, 0, G2_BYTES);
        _copyBytes(pairingInput, 384, _vkAlpha1, 0, G1_BYTES);
        _copyBytes(pairingInput, 512, _vkBeta2, 0, G2_BYTES);
        _copyBytes(pairingInput, 768, vkX, 0, G1_BYTES);
        _copyBytes(pairingInput, 896, _vkGamma2, 0, G2_BYTES);
        _copyBytes(pairingInput, 1152, c, 0, G1_BYTES);
        _copyBytes(pairingInput, 1280, _vkDelta2, 0, G2_BYTES);

        (bool pairingOk, bytes memory pairingOut) = _callPrecompile(EIP2537_PAIRING_CHECK, pairingInput, 32);
        if (!pairingOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        uint256 resultWord;
        assembly {
            resultWord := mload(add(pairingOut, 0x20))
        }
        if (resultWord != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _negateG1(bytes memory pt) internal pure returns (bool ok, bytes memory out) {
        uint256 xHi;
        uint256 xLo;
        uint256 yHi;
        uint256 yLo;
        assembly {
            xHi := mload(add(pt, 0x20))
            xLo := mload(add(pt, 0x40))
            yHi := mload(add(pt, 0x60))
            yLo := mload(add(pt, 0x80))
        }

        // Os 16 bytes superiores de cada elemento Fp devem ser zero e valor < P.
        if (xHi > BLS12_381_P_HI || (xHi == BLS12_381_P_HI && xLo >= BLS12_381_P_LO)) {
            return (false, out);
        }
        if (yHi > BLS12_381_P_HI || (yHi == BLS12_381_P_HI && yLo >= BLS12_381_P_LO)) {
            return (false, out);
        }

        uint256 negYHi;
        uint256 negYLo;
        if (yHi == 0 && yLo == 0) {
            negYHi = 0;
            negYLo = 0;
        } else {
            unchecked {
                if (BLS12_381_P_LO >= yLo) {
                    negYLo = BLS12_381_P_LO - yLo;
                    negYHi = BLS12_381_P_HI - yHi;
                } else {
                    negYLo = BLS12_381_P_LO - yLo;
                    negYHi = BLS12_381_P_HI - yHi - 1;
                }
            }
        }

        out = new bytes(G1_BYTES);
        assembly {
            mstore(add(out, 0x20), xHi)
            mstore(add(out, 0x40), xLo)
            mstore(add(out, 0x60), negYHi)
            mstore(add(out, 0x80), negYLo)
        }
        return (true, out);
    }

    function _callPrecompile(address target, bytes memory input, uint256 expectedReturnSize)
        internal
        view
        returns (bool ok, bytes memory output)
    {
        output = new bytes(expectedReturnSize);
        uint256 returnSize;
        assembly {
            ok := staticcall(gas(), target, add(input, 0x20), mload(input), add(output, 0x20), expectedReturnSize)
            returnSize := returndatasize()
        }
        if (!ok || returnSize != expectedReturnSize) {
            return (false, output);
        }
        return (true, output);
    }

    function _copyBytes(bytes memory dst, uint256 dstOffset, bytes memory src, uint256 srcOffset, uint256 len)
        internal
        pure
    {
        assembly {
            let d := add(add(dst, 0x20), dstOffset)
            let s := add(add(src, 0x20), srcOffset)
            for { let i := 0 } lt(i, len) { i := add(i, 0x20) } {
                mstore(add(d, i), mload(add(s, i)))
            }
        }
    }

    function _isZeroBytes(bytes calldata data) internal pure returns (bool) {
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }

    function _isZeroBytesMem(bytes memory data) internal pure returns (bool) {
        for (uint256 i = 0; i < data.length; i++) {
            if (data[i] != 0) return false;
        }
        return true;
    }
}
