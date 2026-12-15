// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IL2NormVerifier} from "../src/MetacognitiveGate.sol";

/// @title MockL2NormVerifier
/// @notice Verificador determinístico de norma L2 em ponto fixo (escala 1e6) para testes Foundry,
///         validando os compromissos `keccak256` dos vetores `int256[]` empacotados e recomputando
///         a norma L2 exata on-chain.
contract MockL2NormVerifier is IL2NormVerifier {
    function packVector(int256[] memory values) external pure returns (bytes memory) {
        return abi.encode(values);
    }

    function packScalar(int256 value) public pure returns (bytes memory) {
        int256[] memory arr = new int256[](1);
        arr[0] = value;
        return abi.encode(arr);
    }

    function verifyL2Delta(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        bytes calldata weightsBeforePacked,
        bytes calldata weightsAfterPacked
    ) external pure override returns (bool valid, uint256 recomputedDeltaNormFp) {
        if (weightsBeforePacked.length == 0 || weightsAfterPacked.length == 0) {
            return (false, 0);
        }
        if (keccak256(weightsBeforePacked) != modelHashBefore || keccak256(weightsAfterPacked) != modelHashAfter) {
            return (false, 0);
        }

        int256[] memory wb = abi.decode(weightsBeforePacked, (int256[]));
        int256[] memory wa = abi.decode(weightsAfterPacked, (int256[]));
        if (wb.length == 0 || wb.length != wa.length) {
            return (false, 0);
        }

        uint256 sumSq = 0;
        for (uint256 i = 0; i < wb.length; i++) {
            int256 diff = wa[i] - wb[i];
            uint256 absDiff = diff >= 0 ? uint256(diff) : uint256(-diff);
            sumSq += absDiff * absDiff;
        }
        return (true, _sqrt(sumSq));
    }

    function _sqrt(uint256 x) private pure returns (uint256) {
        if (x == 0) return 0;
        uint256 z = (x + 1) / 2;
        uint256 y = x;
        while (z < y) {
            y = z;
            z = (x / z + z) / 2;
        }
        return y;
    }
}
