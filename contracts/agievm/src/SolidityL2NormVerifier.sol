// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IL2NormVerifier} from "./MetacognitiveGate.sol";

/// @title SolidityL2NormVerifier
/// @notice Verificador on-chain puro em Solidity da norma L2 em ponto fixo (escala 1e6) para o invariante MG-1
///         do `MetacognitiveGate.sol`, operando identicamente no Foundry e em qualquer cadeia EVM sem nó Stylus WASM.
/// @dev Guardrail de fronteira de hash:
///      - `SolidityL2NormVerifier` valida compromissos `keccak256(weightsPacked)` sobre vetores `int64` big-endian
///        empacotados (8 bytes por elemento), compatível com `lifelong.py` (`compute_evm_weights_keccak256`).
///      - O coprocessador `stylus-metacognitive-gate` (`fixed_point.rs`) usa `CompactHash32` (SHA-512 truncado a
///        256 bits com domínio `arkhe:fp-weights:v1`). Nunca misture compromissos `keccak256` com `CompactHash32`.
/// @dev Guardrail de limite de gás:
///      - O custo de gás cresce linearmente com a quantidade de elementos (`O(N)` em calldata, ~420 gas/elemento).
///      - `MAX_VECTOR_ELEMENTS` (4096 elementos = 32768 bytes por vetor) limita a execução a ~3,5M de gás no pior
///        caso, mantendo ampla margem de segurança abaixo do limite de bloco EVM de 30M de gás.
contract SolidityL2NormVerifier is IL2NormVerifier {
    /// @notice Limite máximo de elementos `int64` suportado por vetor dentro do limite de gás de bloco EVM.
    uint256 public constant MAX_VECTOR_ELEMENTS = 4096;

    /// @notice Empacota um único escalar `int64` em 8 bytes big-endian.
    function packScalar(int64 value) external pure returns (bytes memory) {
        return abi.encodePacked(bytes8(uint64(value)));
    }

    /// @notice Empacota um vetor `int64[]` em bytes big-endian contíguos (8 bytes por elemento).
    function packVector(int64[] calldata values) external pure returns (bytes memory packed) {
        uint256 len = values.length;
        packed = new bytes(len * 8);
        for (uint256 i = 0; i < len; i++) {
            bytes8 word = bytes8(uint64(values[i]));
            uint256 offset = i * 8;
            for (uint256 j = 0; j < 8; j++) {
                packed[offset + j] = word[j];
            }
        }
    }

    /// @inheritdoc IL2NormVerifier
    /// @notice Verifica os compromissos `keccak256` dos vetores `int64` big-endian empacotados e recomputa
    ///         `floor(sqrt(sum((after[i] - before[i])^2)))` em modo fail-closed.
    function verifyL2Delta(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        bytes calldata weightsBeforePacked,
        bytes calldata weightsAfterPacked
    ) external pure override returns (bool valid, uint256 recomputedDeltaNormFp) {
        uint256 byteLen = weightsBeforePacked.length;
        if (byteLen == 0 || byteLen != weightsAfterPacked.length || (byteLen % 8) != 0) {
            return (false, 0);
        }

        uint256 elementCount = byteLen / 8;
        if (elementCount > MAX_VECTOR_ELEMENTS) {
            return (false, 0);
        }

        if (keccak256(weightsBeforePacked) != modelHashBefore || keccak256(weightsAfterPacked) != modelHashAfter) {
            return (false, 0);
        }

        uint256 sumSq = 0;
        for (uint256 i = 0; i < elementCount; i++) {
            uint256 offset = i * 8;
            int64 beforeVal = int64(uint64(bytes8(weightsBeforePacked[offset:offset + 8])));
            int64 afterVal = int64(uint64(bytes8(weightsAfterPacked[offset:offset + 8])));
            int256 diff = int256(afterVal) - int256(beforeVal);
            uint256 absDiff = diff >= 0 ? uint256(diff) : uint256(-diff);
            // Aritmética verificada do Solidity 0.8 (`absDiff <= 2^64 - 1`, `sumSq <= 4096 * 2^128 << 2^256`).
            sumSq += absDiff * absDiff;
        }

        return (true, _sqrt(sumSq));
    }

    function _sqrt(uint256 x) private pure returns (uint256) {
        if (x == 0) {
            return 0;
        }
        uint256 z = (x / 2) + 1;
        uint256 y = x;
        while (z < y) {
            y = z;
            z = (x / z + z) / 2;
        }
        return y;
    }
}
