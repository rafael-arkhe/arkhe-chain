// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IL2NormVerifier} from "../src/MetacognitiveGate.sol";

/// @title MockL2NormVerifier
/// @notice Doble de teste exclusivo em `contracts/agievm/test/` para paridade contratual de `IL2NormVerifier`,
///         validando compromissos `keccak256` sobre vetores `int64` big-endian empacotados (8 bytes por elemento).
contract MockL2NormVerifier is IL2NormVerifier {
    uint256 public constant MAX_VECTOR_ELEMENTS = 4096;

    function packVector(int64[] memory values) external pure returns (bytes memory packed) {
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

    function packScalar(int256 value) public pure returns (bytes memory) {
        require(value >= type(int64).min && value <= type(int64).max, "int64 overflow");
        // forge-lint: disable-next-line(unsafe-typecast)
        return abi.encodePacked(bytes8(uint64(int64(value))));
    }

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
            sumSq += absDiff * absDiff;
        }
        return (true, _sqrt(sumSq));
    }

    function _sqrt(uint256 x) private pure returns (uint256) {
        if (x == 0) return 0;
        uint256 z = (x / 2) + 1;
        uint256 y = x;
        while (z < y) {
            y = z;
            z = (x / z + z) / 2;
        }
        return y;
    }
}
