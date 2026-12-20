// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {ActionGate} from "../../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../../src/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "../../src/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "../../src/ECDSAVerifier.sol";
import {IChatModel} from "../../src/IChatModel.sol";
import {MockChatModel} from "../../src/MockChatModel.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";
import {ISafetyPlane} from "../../src/ISafetyPlane.sol";
import {SafetyPlane} from "../../src/SafetyPlane.sol";
import {IReplayDifferentialOracle, ReplayDifferentialOracle} from "../ReplayDifferentialOracle.t.sol";

/// @notice Interface mínima do precompile ArbSys (0x64) da Arbitrum para ler o bloco L2.
interface IArbSys {
    function arbBlockNumber() external view returns (uint256);
}

/// @title ChatEvmForkTest
/// @notice Harness M4 de verificação fork contra o front door ChatEVM e fachada AGI-N1 na Arbitrum Sepolia.
/// @dev Executa vm.createSelectFork(RPC_URL, PINNED_BLOCK) em modo fail-closed: exige RPC_URL, PINNED_BLOCK > 0
///      e CHATEVM_ADDRESS configurados, sem pulo silencioso (`vm.skip`).
contract ChatEvmForkTest is Test {
    using stdJson for string;

    uint256 private constant ARBITRUM_SEPOLIA_CHAIN_ID = 421614;
    address private constant ARBSYS_ADDRESS = address(0x64);
    uint256 private constant FORK_PROPOSER_PK = 0xA11CE;
    uint256 private constant FORK_GUARDIAN_PK = 0xC0DE;
    bytes private constant DEFAULT_FORK_PROMPT = bytes("arkhe m4");
    string private constant CANONICAL_REPLAY_VECTOR_PATH = "../golden-vectors/agievm-replay-oracle-v1.json";

    /// @notice Verifica o invariante de compatibilidade de replay() localmente com MockChatModel
    ///         alimentado pelo vetor canônico compartilhado `agievm-replay-oracle-v1.json`.
    function test_replay_compatibility_invariant_local() public {
        string memory rawJson = vm.readFile(CANONICAL_REPLAY_VECTOR_PATH);
        string memory modelCard = rawJson.readString(".model_card");
        bytes memory defaultReply = rawJson.readBytes(".default_reply_hex");
        bytes32 seedSalt = rawJson.readBytes32(".seed_salt");
        bytes memory canonicalPrompt = rawJson.readBytes(".vectors[0].prompt_hex");
        bytes32 expectedTranscriptHash = rawJson.readBytes32(".vectors[0].transcript_hash");

        MockChatModel localModel = new MockChatModel(modelCard, defaultReply, seedSalt);
        ReplayDifferentialOracle oracle = new ReplayDifferentialOracle();
        _assertChatModelReplayCompatible(IChatModel(address(localModel)), canonicalPrompt);

        IChatModel.Answer memory initialAnswer = localModel.chat(canonicalPrompt);
        IChatModel.Answer memory replayedAnswer = localModel.replay(canonicalPrompt, initialAnswer.seed);
        IReplayDifferentialOracle.ReplayVerdict memory verdict = oracle.verifyReplayDifferential(
            IReplayDifferentialOracle.ReplayExpectation({
                prompt: canonicalPrompt,
                expectedSeed: initialAnswer.seed,
                expectedReplyHash: keccak256(initialAnswer.reply),
                expectedTranscriptHash: expectedTranscriptHash
            }),
            replayedAnswer
        );
        assertTrue(verdict.valid, "oraculo diferencial deve validar replay local contra o vetor canonico");
        assertEq(verdict.transcriptHash, expectedTranscriptHash, "transcript_hash local deve coincidir com o canonico");
    }

    /// @notice Teste fork M4 em bloco fixado na Arbitrum Sepolia contra o contrato ChatEVM
    ///         (`0x3165Ad535cFde975687fcB1999a7b6F8E9b1C6D0`).
    function testFork_chatModelReplayOnArbitrumSepolia() public {
        (address chatModelAddress,) = _selectPinnedArbitrumSepoliaFork();

        bytes memory prompt = bytes(vm.envOr("FORK_PROMPT", string("arkhe m4")));
        _assertChatModelReplayCompatible(IChatModel(chatModelAddress), prompt);
    }

    /// @notice Executa ActionGate ponta a ponta no fork pinado e verifica replay() via evento ReceiptAnchored.
    function testFork_actionGateReceiptReplayOnArbitrumSepolia() public {
        (address chatModelAddress,) = _selectPinnedArbitrumSepoliaFork();

        address proposer = vm.addr(FORK_PROPOSER_PK);
        bytes32 modelId = keccak256("chatevm-arbitrum-sepolia-actiongate");
        bytes32 policyId = keccak256("agievm-m4-actiongate-policy-v1");
        bytes32 gateVersion = keccak256("agievm-m4-fork-v0.1.0");
        bytes32 proposalHash = keccak256("agievm-m4-actiongate-proposal-001");
        uint256 nonce = 1;
        bytes memory prompt = bytes(vm.envOr("FORK_PROMPT", string("arkhe m4")));

        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        // Conversão segura para uint64 (timestamp Unix cabe até o ano 584942417355).
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 policyExpiresAt = uint64(block.timestamp + 1 days);
        uint256 policyVersion = policyRegistry.registerPolicy(
            policyId,
            modelId,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:agievm:m4-fork-actiongate"),
            policyExpiresAt,
            keccak256("agievm-m4-actiongate-policy-doc")
        );

        ECDSAVerifier verifier = new ECDSAVerifier();
        SafetyPlane safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: policyId,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agievm-m4-actiongate-policy-doc"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);
        safetyPlane.setWindowConfig(3600, 100);
        safetyPlane.setSignatureVerifier(verifier);

        ModelRegistry modelRegistry = new ModelRegistry();
        modelRegistry.setModel(modelId, chatModelAddress);

        ActionGate gate = new ActionGate(safetyPlane, verifier, modelRegistry, gateVersion, policyId);
        safetyPlane.setAuthorizedGate(address(gate));

        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FORK_PROPOSER_PK, digest);

        vm.recordLogs();
        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            nonce,
            prompt,
            abi.encodePacked(r, s, v),
            abi.encodePacked(proposer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(res.approved, "ActionGate deve aprovar acao valida no fork pinado");
        assertEq(res.reasonCode, ReasonCodes.APPROVED, "reasonCode deve ser APPROVED");

        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 receiptCount;
        bytes32 loggedReceiptHash;
        bytes32 loggedProposalHash;
        bytes32 loggedModelId;
        bytes32 loggedChatSeed;
        uint256 loggedGasUsed;
        bytes32 loggedReplyHash;
        bytes32 loggedGateVersion;
        bytes32 loggedPolicyId;
        bytes32 loggedScheme;

        for (uint256 i = 0; i < logs.length; i++) {
            if (
                logs[i].emitter == address(gate) && logs[i].topics.length == 4
                    && logs[i].topics[0] == ActionGate.ReceiptAnchored.selector
            ) {
                receiptCount++;
                loggedReceiptHash = logs[i].topics[1];
                loggedProposalHash = logs[i].topics[2];
                loggedModelId = logs[i].topics[3];
                (loggedChatSeed, loggedGasUsed, loggedReplyHash, loggedGateVersion, loggedPolicyId, loggedScheme) =
                    abi.decode(logs[i].data, (bytes32, uint256, bytes32, bytes32, bytes32, bytes32));
            }
        }

        assertEq(receiptCount, 1, "ActionGate deve emitir exatamente um evento ReceiptAnchored");
        assertEq(loggedReceiptHash, res.receiptHash, "receiptHash do evento deve coincidir com GateResult");
        assertEq(loggedProposalHash, proposalHash, "proposalHash do evento deve coincidir com a proposta");
        assertEq(loggedModelId, modelId, "modelId do evento deve coincidir com o modelo registrado");
        assertEq(loggedChatSeed, res.chatSeed, "chatSeed do evento deve coincidir com GateResult");
        assertGt(loggedGasUsed, 0, "gasUsed do evento deve ser positivo");
        assertEq(loggedReplyHash, res.replyHash, "replyHash do evento deve coincidir com GateResult");
        assertEq(loggedGateVersion, gateVersion, "gateVersion do evento deve coincidir com o gate");
        assertEq(loggedPolicyId, policyId, "policyId do evento deve coincidir com a politica ativa");
        assertEq(loggedScheme, ReasonCodes.SCHEME_ECDSA_SECP256K1, "signatureScheme do evento deve ser ECDSA");

        address resolvedModel = modelRegistry.resolve(loggedModelId);
        assertEq(resolvedModel, chatModelAddress, "ModelRegistry deve resolver para o ChatEVM forkado");

        IChatModel.Answer memory replayed = IChatModel(resolvedModel).replay(prompt, loggedChatSeed);
        assertEq(keccak256(replayed.reply), loggedReplyHash, "replay().reply deve coincidir com replyHash ancorado");
        assertEq(replayed.seed, loggedChatSeed, "replay().seed deve coincidir com chatSeed ancorado");
    }

    /// @notice Cobertura fork M4 da fachada AGI-N1 com bloco pinado na Arbitrum Sepolia.
    function testFork_agiN1GateFacadeOnPinnedArbitrumSepolia() public {
        (address chatModelAddress,) = _selectPinnedArbitrumSepoliaFork();

        address proposer = vm.addr(FORK_PROPOSER_PK);
        address guardian = vm.addr(FORK_GUARDIAN_PK);
        bytes32 policyId = keccak256("agi-n1-fork-policy-v1");

        ModelRegistry modelRegistry = new ModelRegistry();
        bytes32 modelId = modelRegistry.registerModelVersion(
            "chatevm-arbitrum-sepolia", "0.1.0+fork", chatModelAddress, keccak256("chatevm-fork-prereg-v1")
        );
        modelRegistry.pinModelVersion("chatevm-arbitrum-sepolia", "0.1.0+fork");

        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        uint256 policyVersion = policyRegistry.registerPolicy(
            policyId,
            modelId,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("scope:agi-n1:m4-fork"),
            uint64(block.timestamp + 1 days),
            keccak256("agi-n1-fork-policy-doc")
        );

        ECDSAVerifier verifier = new ECDSAVerifier();
        SafetyPlane safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: policyId,
                policyVersion: policyVersion,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-fork-policy-doc"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);
        safetyPlane.setWindowConfig(3600, 100);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.configureWardenTriumvirate(guardian, address(0x2002), address(0x2003));

        AgiN1GateFacade facade =
            new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, policyId, "2026.12.13-m4", 4_000, 7_500, 1);
        facade.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(proposer), true);
        safetyPlane.setAuthorizedGate(address(facade));

        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("m4-fork-evidence-001");

        AgiN1GateFacade.Proposal memory proposal = AgiN1GateFacade.Proposal({
            proposalHash: keccak256("m4-fork-proposal-approved"),
            modelId: modelId,
            modelName: "chatevm-arbitrum-sepolia",
            modelVersion: "0.1.0+fork",
            contextHash: keccak256("m4-fork-context"),
            payload: DEFAULT_FORK_PROMPT,
            actionType: keccak256("action:read:fork"),
            riskScore: 1_000,
            isWriteAction: false,
            evidenceRefs: refs,
            evidenceCoverage: 9_500,
            pubkey: abi.encodePacked(proposer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            nonce: 1
        });
        AgiN1GateFacade.ComplianceContext memory compliance = AgiN1GateFacade.ComplianceContext({
            consentScope: bytes32(0),
            piiCommitment: bytes32(0),
            regulatoryTrailHash: keccak256("DECRETO_13135_2026_M4_FORK"),
            piiExposed: false,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });

        bytes32 digest = facade.computeSigningDigest(proposal, compliance);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FORK_PROPOSER_PK, digest);
        AgiN1GateFacade.FacadeDecision memory approvedDecision =
            facade.evaluateProposalWithCompliance(proposal, compliance, abi.encodePacked(r, s, v));
        assertTrue(approvedDecision.approved, "proposta valida deve aprovar na fachada AGI-N1 em fork pinado");
        assertEq(approvedDecision.reasonCode, ReasonCodes.APPROVED);

        address resolvedModel = modelRegistry.resolve(approvedDecision.receipt.modelId);
        assertEq(resolvedModel, chatModelAddress, "ModelRegistry deve resolver para o ChatEVM forkado");
        _assertChatModelReplayCompatible(IChatModel(resolvedModel), proposal.payload);

        // Valida SAFETY_VETO assinado irreversível no bloco pinado.
        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(proposal.proposalHash, ReasonCodes.SAFETY_VETO);
        (uint8 vv, bytes32 vr, bytes32 vs) = vm.sign(FORK_GUARDIAN_PK, vetoDigest);
        bytes32 vetoHash = safetyPlane.recordSignedSafetyVeto(
            proposal.proposalHash,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(vr, vs, vv),
            abi.encodePacked(guardian),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        proposal.nonce = 2;
        bytes32 vetoProposalDigest = facade.computeSigningDigest(proposal, compliance);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(FORK_PROPOSER_PK, vetoProposalDigest);
        AgiN1GateFacade.FacadeDecision memory vetoDecision =
            facade.evaluateProposalWithCompliance(proposal, compliance, abi.encodePacked(r2, s2, v2));
        assertFalse(vetoDecision.approved, "SAFETY_VETO assinado deve bloquear a proposta no fork");
        assertEq(vetoDecision.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(vetoDecision.receipt.safetyVetoHash, vetoHash);
    }

    function _selectPinnedArbitrumSepoliaFork() internal returns (address chatModelAddress, uint256 pinnedBlock) {
        string memory rpcUrl = vm.envOr("RPC_URL", string(""));
        require(bytes(rpcUrl).length > 0, "RPC_URL obrigatorio para teste fork M4");

        pinnedBlock = vm.envOr("PINNED_BLOCK", uint256(0));
        require(pinnedBlock > 0, "PINNED_BLOCK obrigatorio para teste fork M4");

        chatModelAddress = vm.envAddress("CHATEVM_ADDRESS");
        require(chatModelAddress != address(0), "CHATEVM_ADDRESS obrigatorio para teste fork M4");

        vm.createSelectFork(rpcUrl, pinnedBlock);
        assertEq(block.chainid, ARBITRUM_SEPOLIA_CHAIN_ID, "fork deve apontar para Arbitrum Sepolia (chainId 421614)");
        assertEq(
            IArbSys(ARBSYS_ADDRESS).arbBlockNumber(),
            pinnedBlock,
            "numero do bloco L2 Arbitrum deve corresponder a PINNED_BLOCK"
        );
        assertGt(block.number, 0, "numero do bloco L1 no fork deve ser positivo");
        assertGt(chatModelAddress.code.length, 0, "CHATEVM_ADDRESS deve possuir bytecode implantado");
    }

    function _assertChatModelReplayCompatible(IChatModel model, bytes memory prompt) internal view {
        string memory modelCard = model.card();
        assertGt(bytes(modelCard).length, 0, "card() deve retornar metadados nao vazios");

        IChatModel.Answer memory initialAnswer = model.chat(prompt);
        IChatModel.Answer memory replayedAnswer = model.replay(prompt, initialAnswer.seed);

        assertEq(
            keccak256(replayedAnswer.read),
            keccak256(initialAnswer.read),
            "replay().read deve coincidir com chat().read"
        );
        assertEq(
            keccak256(replayedAnswer.reply),
            keccak256(initialAnswer.reply),
            "replay().reply deve coincidir com chat().reply"
        );
        assertEq(replayedAnswer.seed, initialAnswer.seed, "replay().seed deve coincidir com chat().seed");
    }
}
