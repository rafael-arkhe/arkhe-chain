// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "../src/IChatModel.sol";

/// @title IReplayDifferentialOracle
/// @notice Contrato de interface canônico para o oráculo diferencial entre `IChatModel.replay()`
///         (Solidity) e o verificador independente Python (`agievm_verifier`), ancorado no schema
///         `agievm-replay-oracle-v1` (`contracts/golden-vectors/agievm-replay-oracle-v1.json`).
interface IReplayDifferentialOracle {
    struct ReplayExpectation {
        bytes prompt;
        bytes32 expectedSeed;
        bytes32 expectedReplyHash;
        bytes32 expectedTranscriptHash;
    }

    struct ReplayVerdict {
        bool valid;
        bytes32 reasonCode;
        bytes32 transcriptHash;
        bytes32 replyHash;
    }

    /// @notice Calcula o hash canônico da transcrição de `IChatModel.replay()`.
    function computeReplayTranscriptHash(bytes calldata prompt, bytes32 seed, IChatModel.Answer calldata answer)
        external
        pure
        returns (bytes32);

    /// @notice Valida fail-closed a resposta de `IChatModel.replay()` contra a expectativa canônica.
    function verifyReplayDifferential(ReplayExpectation calldata expectation, IChatModel.Answer calldata actualAnswer)
        external
        pure
        returns (ReplayVerdict memory);
}
