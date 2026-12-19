// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";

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

/// @title ReplayDifferentialOracle
/// @notice Implementação canônica Solidity do oráculo diferencial `agievm-replay-oracle-v1`.
contract ReplayDifferentialOracle is IReplayDifferentialOracle {
    bytes32 public constant DOMAIN_TAG = keccak256("ARKHE_AGIEVM_REPLAY_ORACLE_V1");

    bytes32 public constant REASON_REPLAY_OK = keccak256("REPLAY_OK");
    bytes32 public constant REASON_SEED_MISMATCH = keccak256("REPLAY_SEED_MISMATCH");
    bytes32 public constant REASON_READ_MISMATCH = keccak256("REPLAY_READ_MISMATCH");
    bytes32 public constant REASON_REPLY_HASH_MISMATCH = keccak256("REPLAY_REPLY_HASH_MISMATCH");
    bytes32 public constant REASON_TRANSCRIPT_MISMATCH = keccak256("REPLAY_TRANSCRIPT_MISMATCH");

    /// @inheritdoc IReplayDifferentialOracle
    function computeReplayTranscriptHash(bytes calldata prompt, bytes32 seed, IChatModel.Answer calldata answer)
        public
        pure
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                DOMAIN_TAG, keccak256(prompt), seed, keccak256(answer.read), keccak256(answer.reply), answer.seed
            )
        );
    }

    /// @inheritdoc IReplayDifferentialOracle
    function verifyReplayDifferential(ReplayExpectation calldata expectation, IChatModel.Answer calldata actualAnswer)
        external
        pure
        override
        returns (ReplayVerdict memory)
    {
        bytes32 actualReplyHash = keccak256(actualAnswer.reply);
        bytes32 actualTranscriptHash =
            computeReplayTranscriptHash(expectation.prompt, expectation.expectedSeed, actualAnswer);

        if (actualAnswer.seed != expectation.expectedSeed) {
            return ReplayVerdict({
                valid: false,
                reasonCode: REASON_SEED_MISMATCH,
                transcriptHash: actualTranscriptHash,
                replyHash: actualReplyHash
            });
        }

        if (keccak256(actualAnswer.read) != keccak256(expectation.prompt)) {
            return ReplayVerdict({
                valid: false,
                reasonCode: REASON_READ_MISMATCH,
                transcriptHash: actualTranscriptHash,
                replyHash: actualReplyHash
            });
        }

        if (actualReplyHash != expectation.expectedReplyHash) {
            return ReplayVerdict({
                valid: false,
                reasonCode: REASON_REPLY_HASH_MISMATCH,
                transcriptHash: actualTranscriptHash,
                replyHash: actualReplyHash
            });
        }

        if (
            expectation.expectedTranscriptHash != bytes32(0)
                && actualTranscriptHash != expectation.expectedTranscriptHash
        ) {
            return ReplayVerdict({
                valid: false,
                reasonCode: REASON_TRANSCRIPT_MISMATCH,
                transcriptHash: actualTranscriptHash,
                replyHash: actualReplyHash
            });
        }

        return ReplayVerdict({
            valid: true, reasonCode: REASON_REPLAY_OK, transcriptHash: actualTranscriptHash, replyHash: actualReplyHash
        });
    }
}

/// @notice Modelo adversário que diverge em `replay()` para validar falha fechada no consumidor.
contract DivergentReplayChatModel is IChatModel {
    bytes private _chatReply;
    bytes private _replayReply;
    bytes32 private _seedSalt;
    bool private _corruptRead;
    bool private _corruptSeed;

    constructor(bytes memory chatReply, bytes memory replayReply, bytes32 seedSalt) {
        _chatReply = chatReply;
        _replayReply = replayReply;
        _seedSalt = seedSalt;
    }

    function setCorruption(bool corruptRead, bool corruptSeed) external {
        _corruptRead = corruptRead;
        _corruptSeed = corruptSeed;
    }

    function chat(bytes calldata prompt) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _chatReply, seed: keccak256(abi.encodePacked(_seedSalt, prompt))});
    }

    function replay(bytes calldata prompt, bytes32 seed) external view override returns (Answer memory) {
        bytes memory readOut = _corruptRead ? abi.encodePacked(prompt, bytes1(0x00)) : prompt;
        bytes32 seedOut = _corruptSeed ? bytes32(uint256(seed) ^ 1) : seed;
        return Answer({read: readOut, reply: _replayReply, seed: seedOut});
    }

    function card() external pure override returns (string memory) {
        return "divergent-replay-chat-model";
    }
}

/// @title ReplayDifferentialOracleTest
/// @notice Valida paridade criptográfica ponta a ponta de `IChatModel.replay()` contra o vetor
///         canônico compartilhado `contracts/golden-vectors/agievm-replay-oracle-v1.json`.
contract ReplayDifferentialOracleTest is Test {
    using stdJson for string;

    string private constant CANONICAL_VECTOR_PATH = "../golden-vectors/agievm-replay-oracle-v1.json";

    ReplayDifferentialOracle private oracle;

    function setUp() public {
        oracle = new ReplayDifferentialOracle();
    }

    /// @notice Verifica que `IChatModel.replay()` reproduz bit a bit todos os casos do vetor canônico
    ///         (`replay_calldata`, `answer_abi_encoded`, `seed`, `read`, `reply` e `transcript_hash`).
    function test_replay_differential_oracle_matches_canonical_vectors() public {
        string memory rawJson = vm.readFile(CANONICAL_VECTOR_PATH);

        assertEq(
            rawJson.readString(".schema_version"),
            "agievm-replay-oracle-v1",
            "schema_version do vetor canonico deve ser agievm-replay-oracle-v1"
        );
        assertEq(
            rawJson.readBytes32(".domain_tag"),
            oracle.DOMAIN_TAG(),
            "domain_tag do vetor canonico deve coincidir com DOMAIN_TAG Solidity"
        );
        assertEq(
            rawJson.readBytes(".replay_selector"),
            abi.encodePacked(IChatModel.replay.selector),
            "replay_selector do vetor canonico deve coincidir com IChatModel.replay.selector"
        );

        string memory modelCard = rawJson.readString(".model_card");
        bytes memory defaultReply = rawJson.readBytes(".default_reply_hex");
        bytes32 seedSalt = rawJson.readBytes32(".seed_salt");
        assertEq(
            seedSalt,
            keccak256(bytes(rawJson.readString(".seed_salt_label"))),
            "seed_salt deve ser keccak256(seed_salt_label)"
        );

        MockChatModel model = new MockChatModel(modelCard, defaultReply, seedSalt);
        assertEq(model.card(), modelCard, "card() deve coincidir com o vetor canonico");

        uint256 vectorCount = 3;
        for (uint256 i = 0; i < vectorCount; i++) {
            string memory prefix = string.concat(".vectors[", vm.toString(i), "]");
            bytes memory prompt = rawJson.readBytes(string.concat(prefix, ".prompt_hex"));
            bytes32 expectedPromptHash = rawJson.readBytes32(string.concat(prefix, ".prompt_hash"));
            bytes32 expectedSeed = rawJson.readBytes32(string.concat(prefix, ".seed"));
            bytes memory expectedRead = rawJson.readBytes(string.concat(prefix, ".expected_read_hex"));
            bytes32 expectedReadHash = rawJson.readBytes32(string.concat(prefix, ".expected_read_hash"));
            bytes memory expectedReply = rawJson.readBytes(string.concat(prefix, ".expected_reply_hex"));
            bytes32 expectedReplyHash = rawJson.readBytes32(string.concat(prefix, ".expected_reply_hash"));
            bytes memory expectedCalldata = rawJson.readBytes(string.concat(prefix, ".replay_calldata"));
            bytes memory expectedAnswerAbi = rawJson.readBytes(string.concat(prefix, ".answer_abi_encoded"));
            bytes32 expectedTranscriptHash = rawJson.readBytes32(string.concat(prefix, ".transcript_hash"));

            assertEq(keccak256(prompt), expectedPromptHash, "prompt_hash divergente");
            assertEq(
                abi.encodeWithSelector(IChatModel.replay.selector, prompt, expectedSeed),
                expectedCalldata,
                "replay_calldata ABI divergente do vetor canonico"
            );

            IChatModel.Answer memory chatAnswer = IChatModel(address(model)).chat(prompt);
            assertEq(chatAnswer.seed, expectedSeed, "chat().seed divergente do vetor canonico");

            IChatModel.Answer memory replayed = IChatModel(address(model)).replay(prompt, expectedSeed);
            assertEq(replayed.read, expectedRead, "replay().read divergente do vetor canonico");
            assertEq(keccak256(replayed.read), expectedReadHash, "replay().read hash divergente");
            assertEq(replayed.reply, expectedReply, "replay().reply divergente do vetor canonico");
            assertEq(keccak256(replayed.reply), expectedReplyHash, "replay().reply hash divergente");
            assertEq(replayed.seed, expectedSeed, "replay().seed divergente do vetor canonico");
            assertEq(abi.encode(replayed), expectedAnswerAbi, "answer_abi_encoded divergente do vetor canonico");

            bytes32 computedTranscript = oracle.computeReplayTranscriptHash(prompt, expectedSeed, replayed);
            assertEq(computedTranscript, expectedTranscriptHash, "transcript_hash divergente do vetor canonico");

            IReplayDifferentialOracle.ReplayVerdict memory verdict = oracle.verifyReplayDifferential(
                IReplayDifferentialOracle.ReplayExpectation({
                    prompt: prompt,
                    expectedSeed: expectedSeed,
                    expectedReplyHash: expectedReplyHash,
                    expectedTranscriptHash: expectedTranscriptHash
                }),
                replayed
            );
            assertTrue(verdict.valid, "oraculo diferencial deve aprovar vetor canonico valido");
            assertEq(verdict.reasonCode, oracle.REASON_REPLAY_OK(), "reasonCode deve ser REPLAY_OK");
            assertEq(verdict.transcriptHash, expectedTranscriptHash, "verdict.transcriptHash divergente");
            assertEq(verdict.replyHash, expectedReplyHash, "verdict.replyHash divergente");
        }
    }

    /// @notice Garante rejeição determinística (fail-closed) para qualquer divergência em reply, seed,
    ///         read ou transcript_hash.
    function test_replay_differential_oracle_rejects_reply_seed_read_and_transcript_divergence() public view {
        string memory rawJson = vm.readFile(CANONICAL_VECTOR_PATH);
        bytes memory prompt = rawJson.readBytes(".vectors[0].prompt_hex");
        bytes32 expectedSeed = rawJson.readBytes32(".vectors[0].seed");
        bytes memory expectedReply = rawJson.readBytes(".vectors[0].expected_reply_hex");
        bytes32 expectedReplyHash = rawJson.readBytes32(".vectors[0].expected_reply_hash");
        bytes32 expectedTranscriptHash = rawJson.readBytes32(".vectors[0].transcript_hash");

        IReplayDifferentialOracle.ReplayExpectation memory expectation = IReplayDifferentialOracle.ReplayExpectation({
            prompt: prompt,
            expectedSeed: expectedSeed,
            expectedReplyHash: expectedReplyHash,
            expectedTranscriptHash: expectedTranscriptHash
        });

        // 1. Adulteração de 1 byte na resposta de replay()
        IReplayDifferentialOracle.ReplayVerdict memory badReply = oracle.verifyReplayDifferential(
            expectation,
            IChatModel.Answer({read: prompt, reply: abi.encodePacked(expectedReply, bytes1(0x01)), seed: expectedSeed})
        );
        assertFalse(badReply.valid, "divergencia em reply deve ser rejeitada");
        assertEq(badReply.reasonCode, oracle.REASON_REPLY_HASH_MISMATCH());

        // 2. Adulteração na seed retornada por replay()
        IReplayDifferentialOracle.ReplayVerdict memory badSeed = oracle.verifyReplayDifferential(
            expectation,
            IChatModel.Answer({read: prompt, reply: expectedReply, seed: bytes32(uint256(expectedSeed) ^ 1)})
        );
        assertFalse(badSeed.valid, "divergencia em seed deve ser rejeitada");
        assertEq(badSeed.reasonCode, oracle.REASON_SEED_MISMATCH());

        // 3. Adulteração no campo read ecoado por replay()
        IReplayDifferentialOracle.ReplayVerdict memory badRead = oracle.verifyReplayDifferential(
            expectation,
            IChatModel.Answer({read: abi.encodePacked(prompt, bytes1(0x21)), reply: expectedReply, seed: expectedSeed})
        );
        assertFalse(badRead.valid, "divergencia em read deve ser rejeitada");
        assertEq(badRead.reasonCode, oracle.REASON_READ_MISMATCH());

        // 4. Adulteração no expectedTranscriptHash mesmo com reply/seed/read coerentes
        IReplayDifferentialOracle.ReplayExpectation memory badTranscriptExp = IReplayDifferentialOracle.ReplayExpectation({
            prompt: prompt,
            expectedSeed: expectedSeed,
            expectedReplyHash: expectedReplyHash,
            expectedTranscriptHash: bytes32(uint256(expectedTranscriptHash) ^ 1)
        });
        IReplayDifferentialOracle.ReplayVerdict memory badTranscript = oracle.verifyReplayDifferential(
            badTranscriptExp, IChatModel.Answer({read: prompt, reply: expectedReply, seed: expectedSeed})
        );
        assertFalse(badTranscript.valid, "divergencia em transcript_hash deve ser rejeitada");
        assertEq(badTranscript.reasonCode, oracle.REASON_TRANSCRIPT_MISMATCH());
    }

    /// @notice Teste consumidor que falha deterministicamente se a verificação diferencial de replay
    ///         for removida ou adulterada diante de um modelo `IChatModel` divergente.
    function test_replay_differential_oracle_consumer_fails_on_divergent_chat_model() public {
        string memory rawJson = vm.readFile(CANONICAL_VECTOR_PATH);
        bytes memory prompt = rawJson.readBytes(".vectors[0].prompt_hex");
        bytes32 expectedSeed = rawJson.readBytes32(".vectors[0].seed");
        bytes memory expectedReply = rawJson.readBytes(".vectors[0].expected_reply_hex");
        bytes32 expectedReplyHash = rawJson.readBytes32(".vectors[0].expected_reply_hash");
        bytes32 expectedTranscriptHash = rawJson.readBytes32(".vectors[0].transcript_hash");
        bytes32 seedSalt = rawJson.readBytes32(".seed_salt");

        DivergentReplayChatModel maliciousModel =
            new DivergentReplayChatModel(expectedReply, bytes("resposta-adulterada-no-replay"), seedSalt);

        IChatModel.Answer memory chatAns = maliciousModel.chat(prompt);
        assertEq(chatAns.seed, expectedSeed, "chat() gera a seed canonica");
        assertEq(keccak256(chatAns.reply), expectedReplyHash, "chat() retorna a resposta esperada");

        IChatModel.Answer memory replayed = maliciousModel.replay(prompt, chatAns.seed);
        IReplayDifferentialOracle.ReplayExpectation memory expectation = IReplayDifferentialOracle.ReplayExpectation({
            prompt: prompt,
            expectedSeed: chatAns.seed,
            expectedReplyHash: keccak256(chatAns.reply),
            expectedTranscriptHash: expectedTranscriptHash
        });

        IReplayDifferentialOracle.ReplayVerdict memory verdictReply =
            oracle.verifyReplayDifferential(expectation, replayed);
        assertFalse(verdictReply.valid, "consumidor deve rejeitar modelo com replay().reply divergente");
        assertEq(verdictReply.reasonCode, oracle.REASON_REPLY_HASH_MISMATCH());
        assertNotEq(verdictReply.transcriptHash, expectedTranscriptHash);

        // Modelo que também corrompe read
        maliciousModel.setCorruption(true, false);
        IReplayDifferentialOracle.ReplayVerdict memory verdictRead =
            oracle.verifyReplayDifferential(expectation, maliciousModel.replay(prompt, chatAns.seed));
        assertFalse(verdictRead.valid, "consumidor deve rejeitar modelo com replay().read divergente");
        assertEq(verdictRead.reasonCode, oracle.REASON_READ_MISMATCH());

        // Modelo que também corrompe seed
        maliciousModel.setCorruption(false, true);
        IReplayDifferentialOracle.ReplayVerdict memory verdictSeed =
            oracle.verifyReplayDifferential(expectation, maliciousModel.replay(prompt, chatAns.seed));
        assertFalse(verdictSeed.valid, "consumidor deve rejeitar modelo com replay().seed divergente");
        assertEq(verdictSeed.reasonCode, oracle.REASON_SEED_MISMATCH());
    }
}
