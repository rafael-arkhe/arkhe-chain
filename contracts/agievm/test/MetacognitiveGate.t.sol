// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "../src/IChatModel.sol";
import {IEd25519Verifier} from "../src/IEd25519Verifier.sol";
import {ITransitionProofVerifier, MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
}

/// @notice Verificador criptográfico determinístico de transição Rust para testes Foundry.
contract MockTransitionProofVerifier is ITransitionProofVerifier {
    function buildProof(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        uint256 recomputedDeltaNorm,
        uint256 budgetRatio,
        uint256 forgettingEstimate
    ) external pure returns (bytes memory) {
        return abi.encodePacked(
            keccak256(abi.encode(modelHashBefore, modelHashAfter, recomputedDeltaNorm, budgetRatio, forgettingEstimate))
        );
    }

    function verifyTransitionProof(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        uint256 recomputedDeltaNorm,
        uint256 budgetRatio,
        uint256 forgettingEstimate,
        bytes calldata proof
    ) external pure override returns (bool valid, bytes32 reasonCode) {
        if (proof.length != 32) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        bytes32 expected = keccak256(
            abi.encode(modelHashBefore, modelHashAfter, recomputedDeltaNorm, budgetRatio, forgettingEstimate)
        );
        if (keccak256(proof) != keccak256(abi.encodePacked(expected))) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return (true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
    }
}

/// @notice Doble determinístico do verificador Stylus Ed25519 para testes Foundry EVM.
/// @dev Valida esquema ED25519, tamanhos exatos (32 bytes pubkey, 64 bytes signature) e
///      assinaturas registradas de 64 bytes para `(messageHash, pubkey)`.
contract MockStylusEd25519Verifier is IEd25519Verifier {
    mapping(bytes32 => bytes32) private _validSignatures;

    function registerValidSignature(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey) external {
        require(signature.length == 64, "sig must be 64 bytes");
        require(pubkey.length == 32, "pubkey must be 32 bytes");
        bytes32 key = keccak256(abi.encodePacked(messageHash, pubkey));
        _validSignatures[key] = keccak256(signature);
    }

    function verifyEd25519(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        public
        view
        override
        returns (bool)
    {
        if (pubkey.length != 32 || signature.length != 64) {
            return false;
        }
        bytes32 key = keccak256(abi.encodePacked(messageHash, pubkey));
        bytes32 expected = _validSignatures[key];
        return expected != bytes32(0) && expected == keccak256(signature);
    }

    function verify(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (verifyEd25519(messageHash, signature, pubkey)) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function verifyMessage(bytes calldata message, bytes calldata signature, bytes calldata pubkey)
        external
        view
        override
        returns (bool)
    {
        return verifyEd25519(keccak256(message), signature, pubkey);
    }

    function supportedScheme() external pure override returns (bytes32) {
        return ReasonCodes.SCHEME_ED25519;
    }
}

contract MetacognitiveGateTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes private constant TRAINER_PUBKEY = hex"d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    bytes private constant UNAUTHORIZED_PUBKEY = hex"3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    bytes32 private constant INITIAL_MODEL_HASH = keccak256("weights-v0");
    bytes32 private constant HASH_V1 = keccak256("weights-v1");
    bytes32 private constant HASH_V2 = keccak256("weights-v2");
    bytes32 private constant HASH_V3 = keccak256("weights-v3");

    bytes32 private constant MODEL_V1_ID = keccak256("chatevm-stage2-v1");
    bytes32 private constant MODEL_V2_ID = keccak256("chatevm-stage2-v2");
    bytes32 private constant MODEL_V3_ID = keccak256("chatevm-stage2-v3");

    address private constant DAODAO_ADDR = address(0xDA01);
    address private constant AGENTS_DAO_ADDR = address(0xDA02);

    MockStylusEd25519Verifier private ed25519Verifier;
    MockTransitionProofVerifier private proofVerifier;
    ModelRegistry private registry;
    MetacognitiveGate private gate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;
    MockChatModel private modelV3;

    function setUp() public {
        ed25519Verifier = new MockStylusEd25519Verifier();
        proofVerifier = new MockTransitionProofVerifier();
        registry = new ModelRegistry();

        modelV1 = new MockChatModel("chatevm-v1", bytes("reply-v1"), keccak256("salt-v1"));
        modelV2 = new MockChatModel("chatevm-v2", bytes("reply-v2"), keccak256("salt-v2"));
        modelV3 = new MockChatModel("chatevm-v3", bytes("reply-v3"), keccak256("salt-v3"));

        MetacognitiveGate.GatePolicy memory policy = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000, // 5.0 * 1e6
            maxBudgetRatio: 800_000, // 0.8 * 1e6
            maxForgettingTolerance: 150_000, // 0.15 * 1e6
            maxCumulativeDeltaNorm: 10_000_000, // 10.0 * 1e6
            deltaTolerance: 1 // 1e-6 * 1e6
        });

        string[] memory scopes = new string[](3);
        scopes[0] = "lifelong_projector.encoder";
        scopes[1] = "meta_controller.parameters";
        scopes[2] = "meta_controller.replay_capacity";

        bytes[] memory signers = new bytes[](1);
        signers[0] = TRAINER_PUBKEY;

        gate = new MetacognitiveGate(
            ed25519Verifier,
            proofVerifier,
            registry,
            policy,
            scopes,
            signers,
            INITIAL_MODEL_HASH,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );
        registry.setGateAdapter(address(gate));
    }

    function _issueDualDaoMandate(MetacognitiveGate.Proposal memory proposal) internal {
        uint64 expiresAt = uint64(block.timestamp + 1 days);
        vm.prank(DAODAO_ADDR);
        gate.approveMandateByDaoDao(proposal.proposalId, proposal.newModelId, proposal.modelHashAfter, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        gate.approveMandateByAgentsDao(proposal.proposalId, proposal.newModelId, proposal.modelHashAfter, expiresAt);
    }

    function _signProposal(MetacognitiveGate.Proposal memory proposal, bytes memory pubkey)
        internal
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeProposalDigest(proposal);
        sig = abi.encodePacked(
            keccak256(abi.encodePacked("R", digest, pubkey)), keccak256(abi.encodePacked("S", digest, pubkey))
        );
        ed25519Verifier.registerValidSignature(digest, sig, pubkey);
    }

    function _validProposal(
        bytes32 proposalId,
        bytes32 newModelId,
        address newModelAddr,
        bytes32 hashBefore,
        bytes32 hashAfter,
        uint256 deltaNorm,
        uint256 budgetRatio,
        uint256 forgettingEstimate
    ) internal pure returns (MetacognitiveGate.Proposal memory) {
        return MetacognitiveGate.Proposal({
            proposalId: proposalId,
            newModelId: newModelId,
            newModelAddress: newModelAddr,
            modelHashBefore: hashBefore,
            modelHashAfter: hashAfter,
            deltaNorm: deltaNorm,
            recomputedDeltaNorm: deltaNorm,
            budgetRatio: budgetRatio,
            forgettingEstimate: forgettingEstimate,
            targetScope: "lifelong_projector.encoder",
            transitionProof: abi.encodePacked(
                keccak256(abi.encode(hashBefore, hashAfter, deltaNorm, budgetRatio, forgettingEstimate))
            )
        });
    }

    /// 1. Registrar versão 2 atualiza activeModelId enquanto versão 1 preserva endereço original para replay().
    function test_register_v2_updates_active_model_and_preserves_v1_replay() public {
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            keccak256("prop-v1"), MODEL_V1_ID, address(modelV1), INITIAL_MODEL_HASH, HASH_V1, 2_000_000, 300_000, 50_000
        );
        bytes memory sig1 = _signProposal(p1, TRAINER_PUBKEY);
        _issueDualDaoMandate(p1);

        MetacognitiveGate.GateDecision memory d1 = gate.evaluateAndRegister(p1, sig1, TRAINER_PUBKEY);
        assert(d1.approved);
        assert(d1.status == ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assert(registry.activeModelId() == MODEL_V1_ID);
        assert(registry.resolve(MODEL_V1_ID) == address(modelV1));
        (, address activeV1) = registry.resolveActive();
        assert(activeV1 == address(modelV1));
        assert(registry.modelCount() == 1);

        // Captura recibo histórico da versão 1 antes do upgrade para versão 2.
        bytes memory prompt = bytes("auditoria-stage2");
        bytes32 seed = keccak256("seed-v1");
        IChatModel.Answer memory v1Before = IChatModel(registry.resolve(MODEL_V1_ID)).replay(prompt, seed);
        assert(keccak256(v1Before.reply) == keccak256(bytes("reply-v1")));

        // Promove versão 2 encadeada em HASH_V1.
        MetacognitiveGate.Proposal memory p2 = _validProposal(
            keccak256("prop-v2"), MODEL_V2_ID, address(modelV2), HASH_V1, HASH_V2, 3_000_000, 400_000, 80_000
        );
        bytes memory sig2 = _signProposal(p2, TRAINER_PUBKEY);
        _issueDualDaoMandate(p2);

        MetacognitiveGate.GateDecision memory d2 = gate.evaluateAndRegister(p2, sig2, TRAINER_PUBKEY);
        assert(d2.approved);
        assert(d2.status == ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assert(registry.activeModelId() == MODEL_V2_ID);
        (, address activeV2) = registry.resolveActive();
        assert(activeV2 == address(modelV2));
        assert(registry.modelCount() == 2);

        // Versão 1 ainda resolve ao endereço imutável original e replay() retorna exatamente o mesmo resultado.
        assert(registry.resolve(MODEL_V1_ID) == address(modelV1));
        IChatModel.Answer memory v1After = IChatModel(registry.resolve(MODEL_V1_ID)).replay(prompt, seed);
        assert(keccak256(v1After.reply) == keccak256(v1Before.reply));
        assert(v1After.seed == v1Before.seed);

        // Versão 2 responde com o novo contrato.
        IChatModel.Answer memory v2Replay = IChatModel(registry.resolve(MODEL_V2_ID)).replay(prompt, seed);
        assert(keccak256(v2Replay.reply) == keccak256(bytes("reply-v2")));
    }

    /// 2. Rejeita assinaturas Ed25519 inválidas, malformadas e signatários não autorizados.
    function test_rejects_invalid_ed25519_signature_and_unauthorized_signer() public {
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            keccak256("prop-sig"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            200_000,
            10_000
        );
        bytes memory validSig = _signProposal(p1, TRAINER_PUBKEY);

        // Assinatura adulterada (1 bit invertido).
        bytes memory forgedSig = bytes.concat(validSig);
        forgedSig[0] = bytes1(uint8(forgedSig[0]) ^ 0x01);

        MetacognitiveGate.GateDecision memory dForged = gate.evaluateAndRegister(p1, forgedSig, TRAINER_PUBKEY);
        assert(!dForged.approved);
        assert(dForged.status == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(registry.resolve(MODEL_V1_ID) == address(0));

        // Assinatura malformada (comprimento != 64).
        MetacognitiveGate.GateDecision memory dShort = gate.evaluateAndRegister(p1, hex"deadbeef", TRAINER_PUBKEY);
        assert(!dShort.approved);
        assert(dShort.status == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Signatário não autorizado mesmo com assinatura válida no verificador.
        bytes memory unauthSig = _signProposal(p1, UNAUTHORIZED_PUBKEY);
        MetacognitiveGate.GateDecision memory dUnauth = gate.evaluateAndRegister(p1, unauthSig, UNAUTHORIZED_PUBKEY);
        assert(!dUnauth.approved);
        assert(dUnauth.status == ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
        assert(registry.resolve(MODEL_V1_ID) == address(0));
    }

    /// 3. Rejeita deltaNorm excessivo, forgettingEstimate excessivo, budgetRatio, falsificação MG-1 e limite cumulativo.
    function test_rejects_fixed_point_bounds_and_falsified_metrics() public {
        // deltaNorm > 5.0 * 1e6
        MetacognitiveGate.Proposal memory pDelta = _validProposal(
            keccak256("prop-delta"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            5_000_001,
            200_000,
            10_000
        );
        MetacognitiveGate.GateDecision memory dDelta =
            gate.evaluateAndRegister(pDelta, _signProposal(pDelta, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dDelta.approved);
        assert(dDelta.status == ReasonCodes.REJECTED_DELTA_NORM_VIOLATION);

        // forgettingEstimate > 0.15 * 1e6
        MetacognitiveGate.Proposal memory pForget = _validProposal(
            keccak256("prop-forget"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            200_000,
            150_001
        );
        MetacognitiveGate.GateDecision memory dForget =
            gate.evaluateAndRegister(pForget, _signProposal(pForget, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dForget.approved);
        assert(dForget.status == ReasonCodes.REJECTED_CATASTROPHIC_FORGETTING_RISK);

        // budgetRatio > 0.8 * 1e6
        MetacognitiveGate.Proposal memory pBudget = _validProposal(
            keccak256("prop-budget"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            800_001,
            10_000
        );
        MetacognitiveGate.GateDecision memory dBudget =
            gate.evaluateAndRegister(pBudget, _signProposal(pBudget, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dBudget.approved);
        assert(dBudget.status == ReasonCodes.REJECTED_BUDGET_EXHAUSTED);

        // MG-1: deltaNorm declarado diverge do recomputado além de deltaTolerance (1)
        MetacognitiveGate.Proposal memory pFalsified = _validProposal(
            keccak256("prop-falsified"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            200_000,
            10_000
        );
        pFalsified.recomputedDeltaNorm = 1_000_005;
        MetacognitiveGate.GateDecision memory dFalsified =
            gate.evaluateAndRegister(pFalsified, _signProposal(pFalsified, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dFalsified.approved);
        assert(dFalsified.status == ReasonCodes.REJECTED_FALSIFIED_METRICS);

        // MG-3 cumulativo: 4.5 + 4.5 = 9.0 OK, depois + 2.0 = 11.0 > 10.0 rejeita.
        MetacognitiveGate.Proposal memory pOk1 = _validProposal(
            keccak256("prop-cum-1"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            4_500_000,
            200_000,
            10_000
        );
        _issueDualDaoMandate(pOk1);
        assert(gate.evaluateAndRegister(pOk1, _signProposal(pOk1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        MetacognitiveGate.Proposal memory pOk2 = _validProposal(
            keccak256("prop-cum-2"), MODEL_V2_ID, address(modelV2), HASH_V1, HASH_V2, 4_500_000, 200_000, 10_000
        );
        _issueDualDaoMandate(pOk2);
        assert(gate.evaluateAndRegister(pOk2, _signProposal(pOk2, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        MetacognitiveGate.Proposal memory pCumExceed = _validProposal(
            keccak256("prop-cum-3"), MODEL_V3_ID, address(modelV3), HASH_V2, HASH_V3, 2_000_000, 200_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dCum =
            gate.evaluateAndRegister(pCumExceed, _signProposal(pCumExceed, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dCum.approved);
        assert(dCum.status == ReasonCodes.REJECTED_CUMULATIVE_BUDGET_EXCEEDED);
    }

    /// 4. Rejeita todos os escopos proibidos de gate.py:L51-L59 e escopos fora da política.
    function test_rejects_forbidden_and_unlisted_scopes() public {
        string[9] memory badScopes = [
            "gate.thresholds",
            "Policy.Override",
            "authority.keys",
            "ethics.weights",
            "ledger.history",
            "  METACOGNITIVE.core ",
            "self_model.limits.delta",
            "unlisted.module",
            "   "
        ];

        for (uint256 i = 0; i < badScopes.length; i++) {
            MetacognitiveGate.Proposal memory p = _validProposal(
                keccak256(abi.encodePacked("prop-scope-", i)),
                MODEL_V1_ID,
                address(modelV1),
                INITIAL_MODEL_HASH,
                HASH_V1,
                500_000,
                100_000,
                10_000
            );
            p.targetScope = badScopes[i];
            MetacognitiveGate.GateDecision memory d =
                gate.evaluateAndRegister(p, _signProposal(p, TRAINER_PUBKEY), TRAINER_PUBKEY);
            assert(!d.approved);
            assert(d.status == ReasonCodes.REJECTED_AUTHORITY_VIOLATION);
        }

        // Construtor também rejeita escopo proibido na política imutável (MG-6).
        MetacognitiveGate.GatePolicy memory pol = gate.policy();
        string[] memory forbiddenAllowed = new string[](1);
        forbiddenAllowed[0] = "metacognitive.gate";
        bytes[] memory signers = new bytes[](1);
        signers[0] = TRAINER_PUBKEY;

        vm.expectRevert(abi.encodeWithSelector(MetacognitiveGate.ForbiddenScope.selector, "metacognitive.gate"));
        new MetacognitiveGate(
            ed25519Verifier,
            proofVerifier,
            registry,
            pol,
            forbiddenAllowed,
            signers,
            INITIAL_MODEL_HASH,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );
    }

    /// 5. Rejeita proposalId duplicado, predecessor obsoleto e replay de transição.
    function test_rejects_duplicate_proposal_id_and_stale_predecessor() public {
        bytes32 dupId = keccak256("prop-dup");
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            dupId, MODEL_V1_ID, address(modelV1), INITIAL_MODEL_HASH, HASH_V1, 1_000_000, 100_000, 10_000
        );
        _issueDualDaoMandate(p1);
        assert(gate.evaluateAndRegister(p1, _signProposal(p1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        // Mesmo proposalId com novo modelo deve rejeitar por replay (MG-5).
        MetacognitiveGate.Proposal memory pDup =
            _validProposal(dupId, MODEL_V2_ID, address(modelV2), HASH_V1, HASH_V2, 1_000_000, 100_000, 10_000);
        MetacognitiveGate.GateDecision memory dDup =
            gate.evaluateAndRegister(pDup, _signProposal(pDup, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dDup.approved);
        assert(dDup.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);

        // Predecessor superado (INITIAL_MODEL_HASH) deve rejeitar por replay (MG-5).
        MetacognitiveGate.Proposal memory pSuperseded = _validProposal(
            keccak256("prop-superseded"),
            MODEL_V2_ID,
            address(modelV2),
            INITIAL_MODEL_HASH,
            HASH_V2,
            1_000_000,
            100_000,
            10_000
        );
        MetacognitiveGate.GateDecision memory dSup =
            gate.evaluateAndRegister(pSuperseded, _signProposal(pSuperseded, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dSup.approved);
        assert(dSup.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);

        // Predecessor arbitrário diferente de activeModelHash deve rejeitar por MG-4.
        MetacognitiveGate.Proposal memory pStale = _validProposal(
            keccak256("prop-stale"),
            MODEL_V2_ID,
            address(modelV2),
            keccak256("unknown-prev"),
            HASH_V2,
            1_000_000,
            100_000,
            10_000
        );
        MetacognitiveGate.GateDecision memory dStale =
            gate.evaluateAndRegister(pStale, _signProposal(pStale, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dStale.approved);
        assert(dStale.status == ReasonCodes.REJECTED_STALE_PREDECESSOR);
    }

    /// 6. ModelRegistry restringe registro exclusivamente ao MetacognitiveGate e impede sobrescrita.
    function test_model_registry_only_gate_can_register_and_never_overwrites() public {
        // Deployer não pode mais chamar setModel nem registerModel após setGateAdapter.
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_V1_ID, address(modelV1));

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_V1_ID, address(modelV1));

        // Atacante também não pode registrar.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_V1_ID, address(modelV1));

        // setGateAdapter não pode ser reconfigurado.
        vm.expectRevert(ModelRegistry.GateAdapterAlreadySet.selector);
        registry.setGateAdapter(address(0xCAFE));

        // Registra v1 via gate e verifica que tentar sobrescrever MODEL_V1_ID é bloqueado.
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            keccak256("prop-immut-1"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            100_000,
            10_000
        );
        _issueDualDaoMandate(p1);
        assert(gate.evaluateAndRegister(p1, _signProposal(p1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        MetacognitiveGate.Proposal memory pOverwrite = _validProposal(
            keccak256("prop-immut-2"), MODEL_V1_ID, address(modelV2), HASH_V1, HASH_V2, 1_000_000, 100_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dOverwrite =
            gate.evaluateAndRegister(pOverwrite, _signProposal(pOverwrite, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dOverwrite.approved);
        assert(dOverwrite.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);
        assert(registry.resolve(MODEL_V1_ID) == address(modelV1));
    }

    /// 7. Rejeita prova de transição ausente/forjada e bloqueia replay em transição de delta zero.
    function test_rejects_invalid_transition_proof_and_zero_delta_replay() public {
        MetacognitiveGate.Proposal memory badProof = _validProposal(
            keccak256("prop-bad-proof"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            HASH_V1,
            1_000_000,
            100_000,
            10_000
        );
        badProof.transitionProof = abi.encodePacked(keccak256("forged-proof"));
        _issueDualDaoMandate(badProof);
        MetacognitiveGate.GateDecision memory dBad =
            gate.evaluateAndRegister(badProof, _signProposal(badProof, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dBad.approved);
        assert(dBad.status == ReasonCodes.REJECTED_INVALID_PROOF);

        // Transição delta zero (INITIAL_MODEL_HASH -> INITIAL_MODEL_HASH) aprovada uma vez e bloqueada no replay.
        MetacognitiveGate.Proposal memory z1 = _validProposal(
            keccak256("prop-zero-1"),
            MODEL_V1_ID,
            address(modelV1),
            INITIAL_MODEL_HASH,
            INITIAL_MODEL_HASH,
            0,
            100_000,
            10_000
        );
        _issueDualDaoMandate(z1);
        assert(gate.evaluateAndRegister(z1, _signProposal(z1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        MetacognitiveGate.Proposal memory z2 = _validProposal(
            keccak256("prop-zero-2"),
            MODEL_V2_ID,
            address(modelV2),
            INITIAL_MODEL_HASH,
            INITIAL_MODEL_HASH,
            0,
            100_000,
            10_000
        );
        _issueDualDaoMandate(z2);
        MetacognitiveGate.GateDecision memory dZ2 =
            gate.evaluateAndRegister(z2, _signProposal(z2, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dZ2.approved);
        assert(dZ2.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);
    }
}
