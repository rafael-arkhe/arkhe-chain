// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "../../src/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "../../src/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "../../src/ECDSAVerifier.sol";
import {IChatModel} from "../../src/IChatModel.sol";
import {MockChatModel} from "../../src/MockChatModel.sol";
import {ModelRegistry} from "../../src/ModelRegistry.sol";
import {ReasonCodes} from "../../src/ReasonCodes.sol";
import {SafetyPlane} from "../../src/SafetyPlane.sol";

/// @title ChatEvmForkTest
/// @notice Harness M4 de verificação fork contra o front door ChatEVM e fachada AGI-N1 na Arbitrum Sepolia.
/// @dev Executa vm.createSelectFork(RPC_URL, PINNED_BLOCK) em modo fail-closed: exige RPC_URL, PINNED_BLOCK > 0
///      e CHATEVM_ADDRESS configurados, sem pulo silencioso (`vm.skip`).
contract ChatEvmForkTest is Test {
    uint256 private constant ARBITRUM_SEPOLIA_CHAIN_ID = 421614;
    uint256 private constant FORK_PROPOSER_PK = 0xA11CE;
    uint256 private constant FORK_GUARDIAN_PK = 0xC0DE;
    bytes private constant DEFAULT_FORK_PROMPT = bytes("agievm-m4-replay-check");

    /// @notice Verifica o invariante de compatibilidade de replay() localmente com MockChatModel.
    function test_replay_compatibility_invariant_local() public {
        MockChatModel localModel =
            new MockChatModel("mock-chatevm-m4-local", bytes("resposta-deterministica"), keccak256("m4-local-salt"));
        _assertChatModelReplayCompatible(IChatModel(address(localModel)), DEFAULT_FORK_PROMPT);
    }

    /// @notice Teste fork M4 em bloco fixado na Arbitrum Sepolia contra o contrato ChatEVM (0x3165ad...).
    function testFork_chatModelReplayOnArbitrumSepolia() public {
        (address chatModelAddress,) = _selectPinnedArbitrumSepoliaFork();

        bytes memory prompt = bytes(vm.envOr("FORK_PROMPT", string("agievm-m4-replay-check")));
        _assertChatModelReplayCompatible(IChatModel(chatModelAddress), prompt);
    }

    /// @notice Cobertura fork M4 da fachada AGI-N1 com bloco pinado na Arbitrum Sepolia.
    function testFork_agiN1GateFacadeOnPinnedArbitrumSepolia() public {
        (address chatModelAddress,) = _selectPinnedArbitrumSepoliaFork();

        address proposer = vm.addr(FORK_PROPOSER_PK);
        address guardian = vm.addr(FORK_GUARDIAN_PK);
        bytes32 modelId = keccak256("chatevm-arbitrum-sepolia-pinned");
        bytes32 policyId = keccak256("agi-n1-fork-policy-v1");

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
        safetyPlane.setActivePolicy(policyId, policyVersion);
        safetyPlane.setModelAllowed(modelId, true);
        safetyPlane.setWindowConfig(3600, 100);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.setGuardian(guardian, true);

        ModelRegistry modelRegistry = new ModelRegistry();
        modelRegistry.setModel(modelId, chatModelAddress);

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

        bytes32 digest = facade.computeSigningDigest(proposal);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(FORK_PROPOSER_PK, digest);
        AgiN1GateFacade.FacadeDecision memory approvedDecision =
            facade.evaluateProposal(proposal, abi.encodePacked(r, s, v));
        assertTrue(approvedDecision.approved, "proposta valida deve aprovar na fachada AGI-N1 em fork pinado");
        assertEq(approvedDecision.reasonCode, ReasonCodes.APPROVED);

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
        bytes32 vetoProposalDigest = facade.computeSigningDigest(proposal);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(FORK_PROPOSER_PK, vetoProposalDigest);
        AgiN1GateFacade.FacadeDecision memory vetoDecision =
            facade.evaluateProposal(proposal, abi.encodePacked(r2, s2, v2));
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
        assertEq(block.number, pinnedBlock, "numero do bloco fork deve corresponder a PINNED_BLOCK");
        assertEq(block.chainid, ARBITRUM_SEPOLIA_CHAIN_ID, "fork deve apontar para Arbitrum Sepolia (chainId 421614)");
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
