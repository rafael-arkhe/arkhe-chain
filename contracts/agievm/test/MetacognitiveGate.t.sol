// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAcalAblationAttestor, MAX_P_VALUE_FP, MIN_SEEDS} from "../src/IAcalAblationAttestor.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IEd25519Verifier} from "../src/IEd25519Verifier.sol";
import {IModelVersionPromoter, MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SolidityL2NormVerifier} from "../src/SolidityL2NormVerifier.sol";

interface Vm {
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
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

    bytes32 private initialModelHash;

    bytes32 private constant MODEL_V1_ID = keccak256("chatevm-stage2-v1");
    bytes32 private constant MODEL_V2_ID = keccak256("chatevm-stage2-v2");
    bytes32 private constant MODEL_V3_ID = keccak256("chatevm-stage2-v3");

    address private constant DAODAO_ADDR = address(0xDA01);
    address private constant AGENTS_DAO_ADDR = address(0xDA02);

    MockStylusEd25519Verifier private ed25519Verifier;
    SolidityL2NormVerifier private l2Verifier;
    ModelRegistry private registry;
    MetacognitiveGate private gate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;
    MockChatModel private modelV3;

    function setUp() public {
        ed25519Verifier = new MockStylusEd25519Verifier();
        l2Verifier = new SolidityL2NormVerifier();
        initialModelHash = keccak256(l2Verifier.packScalar(0));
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
            l2Verifier,
            registry,
            policy,
            scopes,
            signers,
            initialModelHash,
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
        int64 weightBefore,
        int64 weightAfter,
        uint256 deltaNorm,
        uint256 budgetRatio,
        uint256 forgettingEstimate
    ) internal view returns (MetacognitiveGate.Proposal memory) {
        bytes memory wb = l2Verifier.packScalar(weightBefore);
        bytes memory wa = l2Verifier.packScalar(weightAfter);
        return MetacognitiveGate.Proposal({
            proposalId: proposalId,
            newModelId: newModelId,
            newModelAddress: newModelAddr,
            modelHashBefore: keccak256(wb),
            modelHashAfter: keccak256(wa),
            deltaNorm: deltaNorm,
            recomputedDeltaNorm: deltaNorm,
            budgetRatio: budgetRatio,
            forgettingEstimate: forgettingEstimate,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: wb,
            weightsAfterPacked: wa
        });
    }

    /// 1. Registrar versão 2 atualiza activeModelId enquanto versão 1 preserva endereço original para replay().
    function test_register_v2_updates_active_model_and_preserves_v1_replay() public {
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            keccak256("prop-v1"), MODEL_V1_ID, address(modelV1), 0, 2_000_000, 2_000_000, 300_000, 50_000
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

        // Promove versão 2 encadeada em weight=2_000_000 -> 5_000_000 (delta=3_000_000).
        MetacognitiveGate.Proposal memory p2 = _validProposal(
            keccak256("prop-v2"), MODEL_V2_ID, address(modelV2), 2_000_000, 5_000_000, 3_000_000, 500_000, 80_000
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
            keccak256("prop-sig"), MODEL_V1_ID, address(modelV1), 0, 1_000_000, 1_000_000, 200_000, 10_000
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

    /// 3. Rejeita deltaNorm excessivo, forgettingEstimate excessivo, budgetRatio (declarado e recomputado),
    ///    falsificação MG-1 (verificada via IL2NormVerifier) e limite cumulativo.
    function test_rejects_fixed_point_bounds_and_falsified_metrics() public {
        // deltaNorm > 5.0 * 1e6
        MetacognitiveGate.Proposal memory pDelta = _validProposal(
            keccak256("prop-delta"), MODEL_V1_ID, address(modelV1), 0, 5_000_001, 5_000_001, 200_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dDelta =
            gate.evaluateAndRegister(pDelta, _signProposal(pDelta, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dDelta.approved);
        assert(dDelta.status == ReasonCodes.REJECTED_DELTA_NORM_VIOLATION);

        // forgettingEstimate > 0.15 * 1e6
        MetacognitiveGate.Proposal memory pForget = _validProposal(
            keccak256("prop-forget"), MODEL_V1_ID, address(modelV1), 0, 1_000_000, 1_000_000, 200_000, 150_001
        );
        MetacognitiveGate.GateDecision memory dForget =
            gate.evaluateAndRegister(pForget, _signProposal(pForget, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dForget.approved);
        assert(dForget.status == ReasonCodes.REJECTED_CATASTROPHIC_FORGETTING_RISK);

        // budgetRatio > 0.8 * 1e6
        MetacognitiveGate.Proposal memory pBudget = _validProposal(
            keccak256("prop-budget"), MODEL_V1_ID, address(modelV1), 0, 1_000_000, 1_000_000, 800_001, 10_000
        );
        MetacognitiveGate.GateDecision memory dBudget =
            gate.evaluateAndRegister(pBudget, _signProposal(pBudget, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dBudget.approved);
        assert(dBudget.status == ReasonCodes.REJECTED_BUDGET_EXHAUSTED);

        // MG-1: deltaNorm declarado diverge do valor verificado on-chain por IL2NormVerifier (1_000_005 vs 1_000_000)
        MetacognitiveGate.Proposal memory pFalsified = _validProposal(
            keccak256("prop-falsified"), MODEL_V1_ID, address(modelV1), 0, 1_000_005, 1_000_000, 200_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dFalsified =
            gate.evaluateAndRegister(pFalsified, _signProposal(pFalsified, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dFalsified.approved);
        assert(dFalsified.status == ReasonCodes.REJECTED_FALSIFIED_METRICS);

        // MG-1: pesos empacotados não correspondem ao compromisso modelHashAfter
        MetacognitiveGate.Proposal memory pBadWeights = _validProposal(
            keccak256("prop-bad-weights"), MODEL_V1_ID, address(modelV1), 0, 1_000_000, 1_000_000, 200_000, 10_000
        );
        pBadWeights.weightsAfterPacked = l2Verifier.packScalar(9_999_999);
        MetacognitiveGate.GateDecision memory dBadWeights =
            gate.evaluateAndRegister(pBadWeights, _signProposal(pBadWeights, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dBadWeights.approved);
        assert(dBadWeights.status == ReasonCodes.REJECTED_FALSIFIED_METRICS);

        // MG-3 cumulativo + budgetRatio recomputado:
        // Passo 1: 0 -> 4.0 (40% <= 80%) OK.
        MetacognitiveGate.Proposal memory pOk1 = _validProposal(
            keccak256("prop-cum-1"), MODEL_V1_ID, address(modelV1), 0, 4_000_000, 4_000_000, 200_000, 10_000
        );
        _issueDualDaoMandate(pOk1);
        assert(gate.evaluateAndRegister(pOk1, _signProposal(pOk1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        // Passo com budgetRatio declarado baixo (0.2), mas recomputado (4.0 + 4.5) / 10.0 = 0.85 > 0.80 -> rejeita!
        MetacognitiveGate.Proposal memory pRecompBudget = _validProposal(
            keccak256("prop-recomp-budget"),
            MODEL_V2_ID,
            address(modelV2),
            4_000_000,
            8_500_000,
            4_500_000,
            200_000,
            10_000
        );
        MetacognitiveGate.GateDecision memory dRecompBudget =
            gate.evaluateAndRegister(pRecompBudget, _signProposal(pRecompBudget, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dRecompBudget.approved);
        assert(dRecompBudget.status == ReasonCodes.REJECTED_BUDGET_EXHAUSTED);

        // Passo 2: 4.0 -> 8.0 (80% <= 80%) OK.
        MetacognitiveGate.Proposal memory pOk2 = _validProposal(
            keccak256("prop-cum-2"), MODEL_V2_ID, address(modelV2), 4_000_000, 8_000_000, 4_000_000, 200_000, 10_000
        );
        _issueDualDaoMandate(pOk2);
        assert(gate.evaluateAndRegister(pOk2, _signProposal(pOk2, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        // Passo 3: 8.0 + 3.0 = 11.0 > 10.0 -> REJECTED_CUMULATIVE_BUDGET_EXCEEDED.
        MetacognitiveGate.Proposal memory pCumExceed = _validProposal(
            keccak256("prop-cum-3"), MODEL_V3_ID, address(modelV3), 8_000_000, 11_000_000, 3_000_000, 200_000, 10_000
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
                0,
                500_000,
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
            l2Verifier,
            registry,
            pol,
            forbiddenAllowed,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );
    }

    /// 5. Rejeita proposalId duplicado, predecessor obsoleto e replay de transição (incluindo delta zero).
    function test_rejects_duplicate_proposal_id_and_stale_predecessor() public {
        bytes32 dupId = keccak256("prop-dup");
        MetacognitiveGate.Proposal memory p1 =
            _validProposal(dupId, MODEL_V1_ID, address(modelV1), 0, 1_000_000, 1_000_000, 100_000, 10_000);
        _issueDualDaoMandate(p1);
        assert(gate.evaluateAndRegister(p1, _signProposal(p1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        // Mesmo proposalId com novo modelo deve rejeitar por replay (MG-5).
        MetacognitiveGate.Proposal memory pDup =
            _validProposal(dupId, MODEL_V2_ID, address(modelV2), 1_000_000, 2_000_000, 1_000_000, 100_000, 10_000);
        MetacognitiveGate.GateDecision memory dDup =
            gate.evaluateAndRegister(pDup, _signProposal(pDup, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dDup.approved);
        assert(dDup.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);

        // Predecessor superado (weight=0) deve rejeitar por replay (MG-5).
        MetacognitiveGate.Proposal memory pSuperseded = _validProposal(
            keccak256("prop-superseded"), MODEL_V2_ID, address(modelV2), 0, 2_000_000, 2_000_000, 100_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dSup =
            gate.evaluateAndRegister(pSuperseded, _signProposal(pSuperseded, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dSup.approved);
        assert(dSup.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);

        // Predecessor arbitrário diferente de activeModelHash deve rejeitar por MG-4.
        MetacognitiveGate.Proposal memory pStale = _validProposal(
            keccak256("prop-stale"), MODEL_V2_ID, address(modelV2), 999_000, 1_999_000, 1_000_000, 100_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dStale =
            gate.evaluateAndRegister(pStale, _signProposal(pStale, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dStale.approved);
        assert(dStale.status == ReasonCodes.REJECTED_STALE_PREDECESSOR);
    }

    /// 5b. Rejeita replay de transição de delta zero (modelHashBefore == modelHashAfter).
    function test_rejects_zero_delta_transition_replay() public {
        MetacognitiveGate.Proposal memory pZero1 =
            _validProposal(keccak256("prop-zero-1"), MODEL_V1_ID, address(modelV1), 0, 0, 0, 100_000, 10_000);
        _issueDualDaoMandate(pZero1);
        assert(gate.evaluateAndRegister(pZero1, _signProposal(pZero1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        MetacognitiveGate.Proposal memory pZero2 =
            _validProposal(keccak256("prop-zero-2"), MODEL_V2_ID, address(modelV2), 0, 0, 0, 100_000, 10_000);
        _issueDualDaoMandate(pZero2);
        MetacognitiveGate.GateDecision memory dZero2 =
            gate.evaluateAndRegister(pZero2, _signProposal(pZero2, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dZero2.approved);
        assert(dZero2.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);
    }

    /// 6. ModelRegistry restringe registro exclusivamente ao MetacognitiveGate e impede sobrescrita.
    function test_model_registry_only_gate_can_register_and_never_overwrites() public {
        // Deployer não pode mais chamar setModel, registerModel, registerModelVersion nem registerModelVersionWithScheme após setGateAdapter.
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_V1_ID, address(modelV1));

        bytes32 preregHash = keccak256("prereg-metacognitive-gate-v1");

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_V1_ID, address(modelV1), preregHash);

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersion("arkhe-model", "1.0.0", address(modelV1), preregHash);

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersionWithScheme(
            "arkhe-model", "1.0.0", address(modelV1), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, preregHash
        );

        // Atacante também não pode registrar.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_V1_ID, address(modelV1), preregHash);

        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersion("arkhe-model", "1.0.0", address(modelV1), preregHash);

        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersionWithScheme(
            "arkhe-model", "1.0.0", address(modelV1), ReasonCodes.PROOF_SCHEME_BN254_GROTH16_TEE_V1, preregHash
        );

        // setGateAdapter não pode ser reconfigurado.
        vm.expectRevert(ModelRegistry.GateAdapterAlreadySet.selector);
        registry.setGateAdapter(address(0xCAFE));

        // Registra v1 via gate e verifica que tentar sobrescrever MODEL_V1_ID é bloqueado.
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            keccak256("prop-immut-1"), MODEL_V1_ID, address(modelV1), 0, 1_000_000, 1_000_000, 100_000, 10_000
        );
        _issueDualDaoMandate(p1);
        assert(gate.evaluateAndRegister(p1, _signProposal(p1, TRAINER_PUBKEY), TRAINER_PUBKEY).approved);

        MetacognitiveGate.Proposal memory pOverwrite = _validProposal(
            keccak256("prop-immut-2"), MODEL_V1_ID, address(modelV2), 1_000_000, 2_000_000, 1_000_000, 100_000, 10_000
        );
        MetacognitiveGate.GateDecision memory dOverwrite =
            gate.evaluateAndRegister(pOverwrite, _signProposal(pOverwrite, TRAINER_PUBKEY), TRAINER_PUBKEY);
        assert(!dOverwrite.approved);
        assert(dOverwrite.status == ReasonCodes.REJECTED_APPROVAL_REPLAY);
        assert(registry.resolve(MODEL_V1_ID) == address(modelV1));
    }

    /// 7. Seam test: MetacognitiveGate acoplado ao SolidityL2NormVerifier de produção aprova vetor int64 válido
    ///    e rejeita compromisso keccak256 adulterado, delta L2 falsificado ou buffer malformado.
    function test_seam_metacognitive_gate_with_solidity_l2_norm_verifier() public {
        SolidityL2NormVerifier prodL2 = new SolidityL2NormVerifier();
        ModelRegistry prodRegistry = new ModelRegistry();

        int64[] memory beforeVec = new int64[](2);
        beforeVec[0] = 0;
        beforeVec[1] = 0;
        int64[] memory afterVec = new int64[](2);
        afterVec[0] = 3_000_000;
        afterVec[1] = 4_000_000;

        bytes memory wb = prodL2.packVector(beforeVec);
        bytes memory wa = prodL2.packVector(afterVec);
        bytes32 hashBefore = keccak256(wb);
        bytes32 hashAfter = keccak256(wa);

        MetacognitiveGate.GatePolicy memory policy = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 1
        });
        string[] memory scopes = new string[](1);
        scopes[0] = "lifelong_projector.encoder";
        bytes[] memory signers = new bytes[](1);
        signers[0] = TRAINER_PUBKEY;

        MetacognitiveGate prodGate = new MetacognitiveGate(
            ed25519Verifier, prodL2, prodRegistry, policy, scopes, signers, hashBefore, DAODAO_ADDR, AGENTS_DAO_ADDR
        );
        prodRegistry.setGateAdapter(address(prodGate));

        // 1. Proposta com compromisso keccak256 adulterado deve falhar fechado (REJECTED_FALSIFIED_METRICS).
        MetacognitiveGate.Proposal memory badHashProp = MetacognitiveGate.Proposal({
            proposalId: keccak256("seam-bad-hash"),
            newModelId: MODEL_V1_ID,
            newModelAddress: address(modelV1),
            modelHashBefore: hashBefore,
            modelHashAfter: keccak256("tampered-after"),
            deltaNorm: 5_000_000,
            recomputedDeltaNorm: 5_000_000,
            budgetRatio: 500_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: wb,
            weightsAfterPacked: wa
        });
        bytes32 badDigest = prodGate.computeProposalDigest(badHashProp);
        bytes memory badSig = abi.encodePacked(
            keccak256(abi.encodePacked("R", badDigest, TRAINER_PUBKEY)),
            keccak256(abi.encodePacked("S", badDigest, TRAINER_PUBKEY))
        );
        ed25519Verifier.registerValidSignature(badDigest, badSig, TRAINER_PUBKEY);
        MetacognitiveGate.GateDecision memory dBad = prodGate.evaluateAndRegister(badHashProp, badSig, TRAINER_PUBKEY);
        assert(!dBad.approved);
        assert(dBad.status == ReasonCodes.REJECTED_FALSIFIED_METRICS);

        // 2. Proposta com deltaNorm falsificado (4_999_998 vs 5_000_000 real) -> REJECTED_FALSIFIED_METRICS.
        MetacognitiveGate.Proposal memory falsifiedProp = badHashProp;
        falsifiedProp.proposalId = keccak256("seam-falsified-delta");
        falsifiedProp.modelHashAfter = hashAfter;
        falsifiedProp.deltaNorm = 4_999_998;
        falsifiedProp.recomputedDeltaNorm = 4_999_998;
        bytes32 falsifiedDigest = prodGate.computeProposalDigest(falsifiedProp);
        bytes memory falsifiedSig = abi.encodePacked(
            keccak256(abi.encodePacked("R", falsifiedDigest, TRAINER_PUBKEY)),
            keccak256(abi.encodePacked("S", falsifiedDigest, TRAINER_PUBKEY))
        );
        ed25519Verifier.registerValidSignature(falsifiedDigest, falsifiedSig, TRAINER_PUBKEY);
        MetacognitiveGate.GateDecision memory dFalsified =
            prodGate.evaluateAndRegister(falsifiedProp, falsifiedSig, TRAINER_PUBKEY);
        assert(!dFalsified.approved);
        assert(dFalsified.status == ReasonCodes.REJECTED_FALSIFIED_METRICS);

        // 3. Buffer malformado (não múltiplo de 8 bytes) -> REJECTED_FALSIFIED_METRICS.
        MetacognitiveGate.Proposal memory malformedProp = badHashProp;
        malformedProp.proposalId = keccak256("seam-malformed-bytes");
        malformedProp.weightsAfterPacked = hex"0102030405";
        malformedProp.modelHashAfter = keccak256(hex"0102030405");
        bytes32 malformedDigest = prodGate.computeProposalDigest(malformedProp);
        bytes memory malformedSig = abi.encodePacked(
            keccak256(abi.encodePacked("R", malformedDigest, TRAINER_PUBKEY)),
            keccak256(abi.encodePacked("S", malformedDigest, TRAINER_PUBKEY))
        );
        ed25519Verifier.registerValidSignature(malformedDigest, malformedSig, TRAINER_PUBKEY);
        MetacognitiveGate.GateDecision memory dMalformed =
            prodGate.evaluateAndRegister(malformedProp, malformedSig, TRAINER_PUBKEY);
        assert(!dMalformed.approved);
        assert(dMalformed.status == ReasonCodes.REJECTED_FALSIFIED_METRICS);

        // 4. Proposta válida com norma L2 3-4-5 = 5_000_000 e mandato dual-DAO é aprovada.
        MetacognitiveGate.Proposal memory okProp = MetacognitiveGate.Proposal({
            proposalId: keccak256("seam-valid"),
            newModelId: MODEL_V1_ID,
            newModelAddress: address(modelV1),
            modelHashBefore: hashBefore,
            modelHashAfter: hashAfter,
            deltaNorm: 5_000_000,
            recomputedDeltaNorm: 5_000_000,
            budgetRatio: 500_000,
            forgettingEstimate: 10_000,
            targetScope: "lifelong_projector.encoder",
            weightsBeforePacked: wb,
            weightsAfterPacked: wa
        });
        uint64 expiresAt = uint64(block.timestamp + 1 days);
        vm.prank(DAODAO_ADDR);
        prodGate.approveMandateByDaoDao(okProp.proposalId, okProp.newModelId, okProp.modelHashAfter, expiresAt);
        vm.prank(AGENTS_DAO_ADDR);
        prodGate.approveMandateByAgentsDao(okProp.proposalId, okProp.newModelId, okProp.modelHashAfter, expiresAt);

        bytes32 okDigest = prodGate.computeProposalDigest(okProp);
        bytes memory okSig = abi.encodePacked(
            keccak256(abi.encodePacked("R", okDigest, TRAINER_PUBKEY)),
            keccak256(abi.encodePacked("S", okDigest, TRAINER_PUBKEY))
        );
        ed25519Verifier.registerValidSignature(okDigest, okSig, TRAINER_PUBKEY);
        MetacognitiveGate.GateDecision memory dOk = prodGate.evaluateAndRegister(okProp, okSig, TRAINER_PUBKEY);
        assert(dOk.approved);
        assert(dOk.recomputedDeltaNorm == 5_000_000);
        assert(prodRegistry.activeModelId() == MODEL_V1_ID);
    }

    /// 8. Construtor rejeita limiares inválidos da política MG-6 revertendo em InvalidGatePolicy().
    function test_reverts_on_invalid_policy_thresholds() public {
        string[] memory scopes = new string[](1);
        scopes[0] = "lifelong_projector.encoder";
        bytes[] memory signers = new bytes[](1);
        signers[0] = TRAINER_PUBKEY;

        // maxDeltaNorm == 0
        MetacognitiveGate.GatePolicy memory zeroMaxDelta = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 0,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 0
        });
        vm.expectRevert(MetacognitiveGate.InvalidGatePolicy.selector);
        new MetacognitiveGate(
            ed25519Verifier,
            l2Verifier,
            registry,
            zeroMaxDelta,
            scopes,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );

        // maxCumulativeDeltaNorm < maxDeltaNorm
        MetacognitiveGate.GatePolicy memory cumBelowMax = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 4_000_000,
            deltaTolerance: 1
        });
        vm.expectRevert(MetacognitiveGate.InvalidGatePolicy.selector);
        new MetacognitiveGate(
            ed25519Verifier,
            l2Verifier,
            registry,
            cumBelowMax,
            scopes,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );

        // maxBudgetRatio == 0
        MetacognitiveGate.GatePolicy memory zeroBudget = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 0,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 1
        });
        vm.expectRevert(MetacognitiveGate.InvalidGatePolicy.selector);
        new MetacognitiveGate(
            ed25519Verifier,
            l2Verifier,
            registry,
            zeroBudget,
            scopes,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );

        // maxBudgetRatio > FIXED_POINT_SCALE
        MetacognitiveGate.GatePolicy memory budgetOverScale = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 1_000_001,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 1
        });
        vm.expectRevert(MetacognitiveGate.InvalidGatePolicy.selector);
        new MetacognitiveGate(
            ed25519Verifier,
            l2Verifier,
            registry,
            budgetOverScale,
            scopes,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );

        // maxForgettingTolerance > FIXED_POINT_SCALE
        MetacognitiveGate.GatePolicy memory forgettingOverScale = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 1_000_001,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 1
        });
        vm.expectRevert(MetacognitiveGate.InvalidGatePolicy.selector);
        new MetacognitiveGate(
            ed25519Verifier,
            l2Verifier,
            registry,
            forgettingOverScale,
            scopes,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );

        // deltaTolerance > maxDeltaNorm
        MetacognitiveGate.GatePolicy memory tolOverMaxDelta = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 5_000_001
        });
        vm.expectRevert(MetacognitiveGate.InvalidGatePolicy.selector);
        new MetacognitiveGate(
            ed25519Verifier,
            l2Verifier,
            registry,
            tolOverMaxDelta,
            scopes,
            signers,
            initialModelHash,
            DAODAO_ADDR,
            AGENTS_DAO_ADDR
        );
    }

    function _bindVersionRegistryToModelRegistry() internal {
        vm.prank(DAODAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(registry)));
        vm.prank(AGENTS_DAO_ADDR);
        gate.setModelVersionRegistry(IModelVersionPromoter(address(registry)));
    }

    function _signAblationEvidence(IAcalAblationAttestor.AblationEvidence memory ev, bytes memory pubkey)
        internal
        returns (bytes32 digest, bytes memory sig)
    {
        digest = gate.computeAblationDigest(ev);
        sig = abi.encodePacked(
            keccak256(abi.encodePacked("ABL-R", digest, pubkey)), keccak256(abi.encodePacked("ABL-S", digest, pubkey))
        );
        ed25519Verifier.registerValidSignature(digest, sig, pubkey);
    }

    /// 9. Promoção de modelo reverte fail-closed quando o recibo de ablação ACAL está ausente ou não é significativo.
    function test_promoteModel_revertsWhenAblationReceiptMissingOrNotSignificant() public {
        _bindVersionRegistryToModelRegistry();

        string memory modelName = "arkhe-acal-pilot";
        string memory modelVersion = "1.0.0";
        bytes32 modelIdV1 = registry.computeModelId(modelName, modelVersion);

        MetacognitiveGate.Proposal memory p = _validProposal(
            keccak256("prop-acal-reject"), modelIdV1, address(modelV1), 0, 1_000_000, 1_000_000, 200_000, 50_000
        );
        bytes memory propSig = _signProposal(p, TRAINER_PUBKEY);
        _issueDualDaoMandate(p);

        // Caso A: Evidência ausente (campos zerados e assinatura vazia) -> REJECTED_MISSING_ABLATION_EVIDENCE.
        IAcalAblationAttestor.AblationEvidence memory emptyEv = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: bytes32(0),
            baselineAnchor: bytes32(0),
            lesionedAnchor: bytes32(0),
            seedCount: 0,
            pValueFp: 0,
            effectSizeFp: 0,
            lesionDegraded: false
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGate.AblationEvidenceRejected.selector, ReasonCodes.REJECTED_MISSING_ABLATION_EVIDENCE
            )
        );
        gate.evaluateAndRegisterWithPromotion(
            p, propSig, TRAINER_PUBKEY, modelName, modelVersion, emptyEv, bytes32(0), hex"", hex""
        );
        assert(registry.resolve(modelIdV1) == address(0));
        assert(registry.activeModelId() == bytes32(0));

        // Caso B: Quantidade insuficiente de seeds (`seedCount = 19 < MIN_SEEDS = 20`) -> REJECTED_ABLATION_NOT_SIGNIFICANT.
        IAcalAblationAttestor.AblationEvidence memory fewSeedsEv = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256("acal-gwt-hot-lesion-metacognition"),
            baselineAnchor: keccak256("coupled-run-19"),
            lesionedAnchor: keccak256("lesioned-run-19"),
            seedCount: MIN_SEEDS - 1,
            pValueFp: 10_000,
            effectSizeFp: 250_000,
            lesionDegraded: true
        });
        (bytes32 fewDigest, bytes memory fewSig) = _signAblationEvidence(fewSeedsEv, TRAINER_PUBKEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGate.AblationEvidenceRejected.selector, ReasonCodes.REJECTED_ABLATION_NOT_SIGNIFICANT
            )
        );
        gate.evaluateAndRegisterWithPromotion(
            p, propSig, TRAINER_PUBKEY, modelName, modelVersion, fewSeedsEv, fewDigest, fewSig, TRAINER_PUBKEY
        );
        assert(registry.resolve(modelIdV1) == address(0));

        // Caso C: p-valor no limite ou acima (`pValueFp == MAX_P_VALUE_FP = 50_000`, equivalente a p >= 0.05).
        IAcalAblationAttestor.AblationEvidence memory highPEv = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256("acal-gwt-hot-lesion-metacognition"),
            baselineAnchor: keccak256("coupled-run-p05"),
            lesionedAnchor: keccak256("lesioned-run-p05"),
            seedCount: MIN_SEEDS,
            pValueFp: MAX_P_VALUE_FP,
            effectSizeFp: 250_000,
            lesionDegraded: true
        });
        (bytes32 highPDigest, bytes memory highPSig) = _signAblationEvidence(highPEv, TRAINER_PUBKEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGate.AblationEvidenceRejected.selector, ReasonCodes.REJECTED_ABLATION_NOT_SIGNIFICANT
            )
        );
        gate.evaluateAndRegisterWithPromotion(
            p, propSig, TRAINER_PUBKEY, modelName, modelVersion, highPEv, highPDigest, highPSig, TRAINER_PUBKEY
        );
        assert(registry.resolve(modelIdV1) == address(0));

        // Caso D: Lesão no-op (`lesionDegraded == false`) -> REJECTED_ABLATION_NOT_SIGNIFICANT.
        IAcalAblationAttestor.AblationEvidence memory noopEv = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256("acal-gwt-hot-noop"),
            baselineAnchor: keccak256("coupled-run-noop"),
            lesionedAnchor: keccak256("lesioned-run-noop"),
            seedCount: 24,
            pValueFp: 1_000,
            effectSizeFp: 100_000,
            lesionDegraded: false
        });
        (bytes32 noopDigest, bytes memory noopSig) = _signAblationEvidence(noopEv, TRAINER_PUBKEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGate.AblationEvidenceRejected.selector, ReasonCodes.REJECTED_ABLATION_NOT_SIGNIFICANT
            )
        );
        gate.evaluateAndRegisterWithPromotion(
            p, propSig, TRAINER_PUBKEY, modelName, modelVersion, noopEv, noopDigest, noopSig, TRAINER_PUBKEY
        );
        assert(registry.resolve(modelIdV1) == address(0));

        // Caso E: Digest adulterado (`ablationDigest != computeAblationDigest(ev)`) -> REJECTED_MISSING_ABLATION_EVIDENCE.
        IAcalAblationAttestor.AblationEvidence memory validEv = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256("acal-gwt-hot-lesion-broadcast"),
            baselineAnchor: keccak256("coupled-run-ok"),
            lesionedAnchor: keccak256("lesioned-run-ok"),
            seedCount: 20,
            pValueFp: 12_000,
            effectSizeFp: 420_000,
            lesionDegraded: true
        });
        (, bytes memory validSig) = _signAblationEvidence(validEv, TRAINER_PUBKEY);
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGate.AblationEvidenceRejected.selector, ReasonCodes.REJECTED_MISSING_ABLATION_EVIDENCE
            )
        );
        gate.evaluateAndRegisterWithPromotion(
            p,
            propSig,
            TRAINER_PUBKEY,
            modelName,
            modelVersion,
            validEv,
            keccak256("forged-ablation-digest"),
            validSig,
            TRAINER_PUBKEY
        );
        assert(registry.resolve(modelIdV1) == address(0));
        assert(registry.activeModelId() == bytes32(0));
    }

    /// 10. Promoção com recibo assinado de ablação pareada ACAL é aceita, substitui o escalar isolado
    ///     `forgettingEstimate` na promoção e preserva 100% do replay histórico no `ModelRegistry`.
    function test_promoteModel_acceptsPairedAcalAblationAndPreservesHistoricalReplay() public {
        _bindVersionRegistryToModelRegistry();

        string memory modelName = "arkhe-acal-pilot";
        string memory verV1 = "1.0.0";
        string memory verV2 = "2.0.0";
        bytes32 modelIdV1 = registry.computeModelId(modelName, verV1);
        bytes32 modelIdV2 = registry.computeModelId(modelName, verV2);

        // Promoção v1 com evidência pareada ACAL (`lesion_metacognition`, n=20, p=0.012 < 0.05).
        MetacognitiveGate.Proposal memory p1 = _validProposal(
            keccak256("prop-acal-v1"), modelIdV1, address(modelV1), 0, 2_000_000, 2_000_000, 300_000, 50_000
        );
        bytes memory sig1 = _signProposal(p1, TRAINER_PUBKEY);
        _issueDualDaoMandate(p1);

        IAcalAblationAttestor.AblationEvidence memory ev1 = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256("acal-gwt-hot-lesion-metacognition-v1"),
            baselineAnchor: keccak256("coupled-anchor-v1"),
            lesionedAnchor: keccak256("lesioned-anchor-v1"),
            seedCount: 20,
            pValueFp: 12_000,
            effectSizeFp: 350_000,
            lesionDegraded: true
        });
        (bytes32 digest1, bytes memory ablSig1) = _signAblationEvidence(ev1, TRAINER_PUBKEY);

        MetacognitiveGate.GateDecision memory d1 = gate.evaluateAndRegisterWithPromotion(
            p1, sig1, TRAINER_PUBKEY, modelName, verV1, ev1, digest1, ablSig1, TRAINER_PUBKEY
        );
        assert(d1.approved);
        assert(d1.status == ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assert(gate.approvedAblationDigests(modelIdV1) == digest1);
        assert(registry.activeModelId() == modelIdV1);
        assert(registry.resolve(modelIdV1) == address(modelV1));

        // Captura resposta histórica determinística de replay() na v1 antes da promoção para v2.
        bytes memory prompt = bytes("auditoria-acal-replay");
        bytes32 seed = keccak256("seed-acal-v1");
        IChatModel.Answer memory v1Before = IChatModel(registry.resolve(modelIdV1)).replay(prompt, seed);
        assert(keccak256(v1Before.reply) == keccak256(bytes("reply-v1")));

        // Promoção v2 com evidência pareada ACAL (`lesion_broadcast`, n=24, p=0.004 < 0.05).
        // Nota: forgettingEstimate=999_999 excede o antigo limiar escalar isolado (150_000), comprovando
        // que a promoção substituiu a heurística escalar isolada pelo contrato pareado de ablação ACAL.
        MetacognitiveGate.Proposal memory p2 = _validProposal(
            keccak256("prop-acal-v2"), modelIdV2, address(modelV2), 2_000_000, 5_000_000, 3_000_000, 500_000, 999_999
        );
        bytes memory sig2 = _signProposal(p2, TRAINER_PUBKEY);
        _issueDualDaoMandate(p2);

        IAcalAblationAttestor.AblationEvidence memory ev2 = IAcalAblationAttestor.AblationEvidence({
            benchmarkId: keccak256("acal-gwt-hot-lesion-broadcast-v2"),
            baselineAnchor: keccak256("coupled-anchor-v2"),
            lesionedAnchor: keccak256("lesioned-anchor-v2"),
            seedCount: 24,
            pValueFp: 4_000,
            effectSizeFp: 820_000,
            lesionDegraded: true
        });
        (bytes32 digest2, bytes memory ablSig2) = _signAblationEvidence(ev2, TRAINER_PUBKEY);

        MetacognitiveGate.GateDecision memory d2 = gate.evaluateAndRegisterWithPromotion(
            p2, sig2, TRAINER_PUBKEY, modelName, verV2, ev2, digest2, ablSig2, TRAINER_PUBKEY
        );
        assert(d2.approved);
        assert(d2.status == ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        assert(gate.approvedAblationDigests(modelIdV2) == digest2);
        assert(registry.activeModelId() == modelIdV2);
        assert(registry.resolve(modelIdV2) == address(modelV2));

        // Replay histórico da v1 permanece 100% preservado após a promoção da v2.
        assert(registry.resolve(modelIdV1) == address(modelV1));
        IChatModel.Answer memory v1After = IChatModel(registry.resolve(modelIdV1)).replay(prompt, seed);
        assert(keccak256(v1After.reply) == keccak256(v1Before.reply));
        assert(v1After.seed == v1Before.seed);

        // Modelo v2 responde com o novo contrato promovido.
        IChatModel.Answer memory v2Replay = IChatModel(registry.resolve(modelIdV2)).replay(prompt, seed);
        assert(keccak256(v2Replay.reply) == keccak256(bytes("reply-v2")));
    }
}
