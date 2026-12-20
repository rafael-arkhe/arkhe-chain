// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";
import {IWormGraphReceiptAnchor} from "../src/IWormGraphN1Anchor.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
    function expectRevert(bytes4 selector) external;
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory entries);
}

contract WormGraphReceiptAnchorTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant OTHER_PK = 0xB0B;

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage1-v0.1.0");
    bytes32 private constant POLICY_ID = keccak256("policy-stage1-default");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v1");
    bytes32 private constant PROPOSAL_1 = keccak256("proposal-cycle-1");
    bytes32 private constant PROPOSAL_2 = keccak256("proposal-cycle-2");
    bytes32 private constant PROPOSAL_3 = keccak256("proposal-cycle-3");
    bytes private constant PROMPT_1 = bytes("cycle-1:COLLECT_METRICS");
    bytes private constant PROMPT_2 = bytes("cycle-2:OPTIMIZE_CONGESTION");
    bytes private constant PROMPT_3 = bytes("cycle-3:MAINTAIN_STEADY_STATE");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage1-ok");

    SafetyPlaneStub private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    WormGraphReceiptAnchor private anchor;
    address private signer;

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed parentHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint64 sequence,
        bytes32 mmrRoot
    );

    event CheckpointAnchored(
        bytes32 indexed tenantIdHash,
        bytes32 indexed streamIdHash,
        uint64 indexed leafCount,
        uint64 mmrSize,
        bytes32 mmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpTo,
        bytes32 actionGateReceiptHash,
        uint64 anchoredAt,
        address submitter
    );

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetyPlane = new SafetyPlaneStub();
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage1", DEFAULT_REPLY, keccak256("salt-stage1"));
        registry.setModel(MODEL_ID, address(mockModel));
        gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        anchor = new WormGraphReceiptAnchor(address(0));
        anchor.setActionGate(address(gate));
        gate.setReceiptAnchor(anchor);
    }

    function _signAction(uint256 pk, bytes32 proposalHash, bytes32 modelId, uint256 nonce, bytes memory prompt)
        internal
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, prompt, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Chamadores não autorizados não podem invocar `anchorReceipt`.
    function test_unauthorized_caller_cannot_anchor_receipt() public {
        vm.prank(address(0xBEEF));
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorReceipt(keccak256("r1"), MODEL_ID, keccak256("seed1"));

        // Nem o próprio deployer pode chamar anchorReceipt diretamente; apenas ActionGate.
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorReceipt(keccak256("r1"), MODEL_ID, keccak256("seed1"));
    }

    /// 2. Vínculo de ActionGate e ReceiptAnchor é restrito ao deployer e imutável após definido.
    function test_binding_is_deployer_only_and_one_time() public {
        WormGraphReceiptAnchor freshAnchor = new WormGraphReceiptAnchor(address(0));

        vm.prank(address(0xCAFE));
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        freshAnchor.setActionGate(address(gate));

        vm.expectRevert(WormGraphReceiptAnchor.ZeroAddress.selector);
        freshAnchor.setActionGate(address(0));

        freshAnchor.setActionGate(address(gate));
        vm.expectRevert(WormGraphReceiptAnchor.ActionGateAlreadySet.selector);
        freshAnchor.setActionGate(address(gate));

        vm.prank(address(0xCAFE));
        vm.expectRevert(ActionGate.Unauthorized.selector);
        gate.setReceiptAnchor(freshAnchor);

        vm.expectRevert(ActionGate.ReceiptAnchorAlreadySet.selector);
        gate.setReceiptAnchor(freshAnchor);
    }

    /// 3. Execuções aprovadas emitem `ReceiptAnchored` com sequência monotônica, `parentHash` encadeado e `mmrRoot`.
    function test_approved_actions_anchor_monotonic_receipt_chain_and_mmr() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Ciclo 1
        bytes memory sig1 = _signAction(SIGNER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        IChatModel.Answer memory expectedAns1 = mockModel.chat(PROMPT_1);
        bytes32 expectedReceipt1 = keccak256(
            abi.encode(
                PROPOSAL_1,
                MODEL_ID,
                uint256(1),
                expectedAns1.seed,
                keccak256(expectedAns1.reply),
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );
        bytes32 expectedMmr1 = expectedReceipt1;

        vm.expectEmit(true, true, true, true, address(anchor));
        emit ReceiptAnchored(expectedReceipt1, bytes32(0), MODEL_ID, expectedAns1.seed, 1, expectedMmr1);

        ActionGate.GateResult memory res1 = gate.executeAction(
            PROPOSAL_1,
            MODEL_ID,
            1,
            PROMPT_1,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res1.approved);
        assert(anchor.sequence() == 1);
        assert(anchor.latestReceiptHash() == expectedReceipt1);
        assert(anchor.mmrRoot() == expectedMmr1);

        // Ciclo 2
        bytes memory sig2 = _signAction(SIGNER_PK, PROPOSAL_2, MODEL_ID, 2, PROMPT_2);
        IChatModel.Answer memory expectedAns2 = mockModel.chat(PROMPT_2);
        bytes32 expectedReceipt2 = keccak256(
            abi.encode(
                PROPOSAL_2,
                MODEL_ID,
                uint256(2),
                expectedAns2.seed,
                keccak256(expectedAns2.reply),
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );
        bytes32 expectedMmr2 = keccak256(abi.encodePacked(expectedReceipt1, expectedReceipt2));

        vm.expectEmit(true, true, true, true, address(anchor));
        emit ReceiptAnchored(expectedReceipt2, expectedReceipt1, MODEL_ID, expectedAns2.seed, 2, expectedMmr2);

        ActionGate.GateResult memory res2 = gate.executeAction(
            PROPOSAL_2,
            MODEL_ID,
            2,
            PROMPT_2,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res2.approved);
        assert(anchor.sequence() == 2);
        assert(anchor.latestReceiptHash() == expectedReceipt2);
        assert(anchor.mmrRoot() == expectedMmr2);

        // Ciclo 3 (testa bagging de múltiplos picos: peaks[1] e peaks[0])
        bytes memory sig3 = _signAction(SIGNER_PK, PROPOSAL_3, MODEL_ID, 3, PROMPT_3);
        IChatModel.Answer memory expectedAns3 = mockModel.chat(PROMPT_3);
        bytes32 expectedReceipt3 = keccak256(
            abi.encode(
                PROPOSAL_3,
                MODEL_ID,
                uint256(3),
                expectedAns3.seed,
                keccak256(expectedAns3.reply),
                GATE_VERSION,
                POLICY_ID,
                ReasonCodes.SCHEME_ECDSA_SECP256K1
            )
        );
        bytes32 expectedMmr3 = keccak256(abi.encodePacked(expectedMmr2, expectedReceipt3));

        ActionGate.GateResult memory res3 = gate.executeAction(
            PROPOSAL_3,
            MODEL_ID,
            3,
            PROMPT_3,
            sig3,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res3.approved);
        assert(anchor.sequence() == 3);
        assert(anchor.latestReceiptHash() == expectedReceipt3);
        assert(anchor.mmrRoot() == expectedMmr3);

        WormGraphReceiptAnchor.AnchoredReceipt memory stored2 = anchor.getReceipt(2);
        assert(stored2.receiptHash == expectedReceipt2);
        assert(stored2.parentHash == expectedReceipt1);
        assert(stored2.modelId == MODEL_ID);
        assert(stored2.chatSeed == expectedAns2.seed);
        assert(stored2.sequence == 2);
        assert(stored2.mmrRoot == expectedMmr2);

        // Verificação via replay() do whitepaper IChatModel.
        IChatModel.Answer memory replayed2 = mockModel.replay(PROMPT_2, stored2.chatSeed);
        assert(replayed2.seed == stored2.chatSeed);
        assert(keccak256(replayed2.reply) == res2.replyHash);
    }

    /// 4. Veto do SafetyPlaneStub não chama `chat()` nem `anchorReceipt()` e não emite `ReceiptAnchored`.
    function test_safety_plane_veto_emits_no_receipt_anchored() public {
        safetyPlane.setProposalVeto(PROPOSAL_1, true);
        bytes memory sig = _signAction(SIGNER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.expectCall(address(anchor), abi.encodeWithSelector(WormGraphReceiptAnchor.anchorReceipt.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_1,
            MODEL_ID,
            1,
            PROMPT_1,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_SAFETY_PLANE);
        assert(anchor.sequence() == 0);
        assert(anchor.latestReceiptHash() == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 5. Falha na verificação de assinatura não chama `chat()` nem `anchorReceipt()` e não emite `ReceiptAnchored`.
    function test_invalid_signature_emits_no_receipt_anchored() public {
        bytes memory badSig = _signAction(OTHER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        bytes memory pubkey = abi.encodePacked(signer);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        vm.expectCall(address(anchor), abi.encodeWithSelector(WormGraphReceiptAnchor.anchorReceipt.selector), 0);
        vm.recordLogs();

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_1,
            MODEL_ID,
            1,
            PROMPT_1,
            badSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(anchor.sequence() == 0);
        assert(anchor.latestReceiptHash() == bytes32(0));
        assert(vm.getRecordedLogs().length == 0);
    }

    /// 6. Vinculação de `checkpointSubmitter` é restrita ao deployer, não-nula e única.
    function test_checkpoint_submitter_binding_is_deployer_only_and_one_time() public {
        address submitter = address(0x50B1);

        vm.prank(address(0xCAFE));
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.setCheckpointSubmitter(submitter);

        vm.expectRevert(WormGraphReceiptAnchor.ZeroAddress.selector);
        anchor.setCheckpointSubmitter(address(0));

        anchor.setCheckpointSubmitter(submitter);
        assert(anchor.checkpointSubmitter() == submitter);

        vm.expectRevert(WormGraphReceiptAnchor.CheckpointSubmitterAlreadySet.selector);
        anchor.setCheckpointSubmitter(address(0x50B2));
    }

    /// 7. Apenas `checkpointSubmitter` pode chamar `anchorCheckpoint`, isolado de `actionGate` e do storage de recibos.
    function test_anchor_checkpoint_enforces_role_and_storage_isolation() public {
        address submitter = address(0x50B1);
        bytes32 tenantHash = keccak256(bytes("tenant-local"));
        bytes32 streamHash = keccak256(bytes("stream-a"));
        bytes32 root = keccak256("mmr-root-3");
        bytes32 profileDigest = keccak256("profile-digest");
        bytes32 coveredUpTo = keccak256("covered-up-to-3");
        bytes32 receiptHash = keccak256("action-gate-receipt-3");

        // Sem checkpointSubmitter vinculado, ninguém pode ancorar checkpoint.
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorCheckpoint(tenantHash, streamHash, 3, 4, root, profileDigest, coveredUpTo, receiptHash);

        anchor.setCheckpointSubmitter(submitter);

        // ActionGate não pode chamar anchorCheckpoint; checkpointSubmitter não pode chamar anchorReceipt.
        vm.prank(address(gate));
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorCheckpoint(tenantHash, streamHash, 3, 4, root, profileDigest, coveredUpTo, receiptHash);

        vm.prank(submitter);
        vm.expectRevert(WormGraphReceiptAnchor.Unauthorized.selector);
        anchor.anchorReceipt(receiptHash, MODEL_ID, keccak256("seed"));

        // Ancoragem de checkpoint não altera sequência nem MMR dos recibos de ActionGate.
        vm.warp(1_700_000_042);
        vm.prank(submitter);
        anchor.anchorCheckpoint(tenantHash, streamHash, 3, 4, root, profileDigest, coveredUpTo, receiptHash);

        assert(anchor.sequence() == 0);
        assert(anchor.latestReceiptHash() == bytes32(0));
        assert(anchor.mmrRoot() == bytes32(0));
    }

    /// 8. `anchorCheckpoint` e `getCheckpoint` atendem ao layout ABI estático de 256 bytes esperado por `evm_anchor.rs`.
    function test_anchor_and_get_checkpoint_abi_layout_idempotency_and_conflicts() public {
        address submitter = address(0x4242424242424242424242424242424242424242);
        anchor.setCheckpointSubmitter(submitter);

        bytes32 tenantHash = keccak256(bytes("tenant-local"));
        bytes32 streamHash = keccak256(bytes("stream-a"));
        uint64 leafCount = 3;
        uint64 mmrSize = 4;
        bytes32 root = keccak256("mmr-root-3");
        bytes32 profileDigest = keccak256("profile-digest");
        bytes32 coveredUpTo = keccak256("covered-up-to-3");
        bytes32 receiptHash = keccak256("action-gate-receipt-3");

        // Checkpoint ausente retorna tupla zerada de 256 bytes (leafCount == 0).
        WormGraphReceiptAnchor.CheckpointRecord memory absent = anchor.getCheckpoint(tenantHash, streamHash, leafCount);
        assert(absent.leafCount == 0);

        // Validações de entrada inválida.
        vm.prank(submitter);
        vm.expectRevert(WormGraphReceiptAnchor.InvalidCheckpoint.selector);
        anchor.anchorCheckpoint(tenantHash, streamHash, 0, 0, root, profileDigest, coveredUpTo, receiptHash);

        vm.prank(submitter);
        vm.expectRevert(WormGraphReceiptAnchor.InvalidCheckpoint.selector);
        anchor.anchorCheckpoint(tenantHash, streamHash, 3, 2, root, profileDigest, coveredUpTo, receiptHash);

        vm.prank(submitter);
        vm.expectRevert(WormGraphReceiptAnchor.InvalidCheckpoint.selector);
        anchor.anchorCheckpoint(tenantHash, streamHash, 3, 4, bytes32(0), profileDigest, coveredUpTo, receiptHash);

        // Ancoragem bem-sucedida emite CheckpointAnchored com timestamp e submitter.
        vm.warp(1_700_000_042);
        vm.expectEmit(true, true, true, true, address(anchor));
        emit CheckpointAnchored(
            tenantHash,
            streamHash,
            leafCount,
            mmrSize,
            root,
            profileDigest,
            coveredUpTo,
            receiptHash,
            1_700_000_042,
            submitter
        );
        vm.prank(submitter);
        anchor.anchorCheckpoint(
            tenantHash, streamHash, leafCount, mmrSize, root, profileDigest, coveredUpTo, receiptHash
        );

        // Verifica que getCheckpoint(bytes32,bytes32,uint64) retorna exatamente 256 bytes (8 palavras ABI).
        (bool ok, bytes memory raw) = address(anchor)
            .staticcall(
                abi.encodeWithSignature("getCheckpoint(bytes32,bytes32,uint64)", tenantHash, streamHash, leafCount)
            );
        assert(ok);
        assert(raw.length == 256);

        (
            uint64 decLeafCount,
            uint64 decMmrSize,
            bytes32 decRoot,
            bytes32 decProfileDigest,
            bytes32 decCoveredUpTo,
            bytes32 decReceiptHash,
            uint64 decAnchoredAt,
            address decSubmitter
        ) = abi.decode(raw, (uint64, uint64, bytes32, bytes32, bytes32, bytes32, uint64, address));

        assert(decLeafCount == leafCount);
        assert(decMmrSize == mmrSize);
        assert(decRoot == root);
        assert(decProfileDigest == profileDigest);
        assert(decCoveredUpTo == coveredUpTo);
        assert(decReceiptHash == receiptHash);
        assert(decAnchoredAt == 1_700_000_042);
        assert(decSubmitter == submitter);

        // Reenvio idêntico é idempotente e não emite logs (newly_anchored = false no Rust).
        vm.recordLogs();
        vm.prank(submitter);
        anchor.anchorCheckpoint(
            tenantHash, streamHash, leafCount, mmrSize, root, profileDigest, coveredUpTo, receiptHash
        );
        assert(vm.getRecordedLogs().length == 0);

        // Conflito para a mesma chave (tenantIdHash, streamIdHash, leafCount) reverte.
        vm.prank(submitter);
        vm.expectRevert(WormGraphReceiptAnchor.ConflictingCheckpoint.selector);
        anchor.anchorCheckpoint(
            tenantHash,
            streamHash,
            leafCount,
            mmrSize,
            keccak256("tampered-root"),
            profileDigest,
            coveredUpTo,
            receiptHash
        );
    }

    /// 9. Paridade de replay e ancoragem do `profileDigest` de ablação ACAL (`coupled` vs `lesioned`, `n >= 20`).
    function test_wormgraph_ablation_checkpoint_replay_parity() public {
        address submitter = address(0xAB1A7E);
        anchor.setCheckpointSubmitter(submitter);

        bytes memory pubkey = abi.encodePacked(signer);

        // Executa dois ciclos aprovados via ActionGate para ancorar recibos e validar replay determinístico.
        bytes memory sig1 = _signAction(SIGNER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        ActionGate.GateResult memory res1 = gate.executeAction(
            PROPOSAL_1,
            MODEL_ID,
            1,
            PROMPT_1,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res1.approved);

        bytes memory sig2 = _signAction(SIGNER_PK, PROPOSAL_2, MODEL_ID, 2, PROMPT_2);
        ActionGate.GateResult memory res2 = gate.executeAction(
            PROPOSAL_2,
            MODEL_ID,
            2,
            PROMPT_2,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res2.approved);

        bytes32 coupledMmrRoot = anchor.mmrRoot();
        bytes32 lastReceiptHash = anchor.latestReceiptHash();
        assert(anchor.sequence() == 2);
        assert(coupledMmrRoot != bytes32(0));

        // Deriva `profileDigest` canônico idêntico a `compute_ablation_profile_digest` em `stylus_gate.py`.
        bytes32 lesionedMmrRoot = keccak256(abi.encodePacked("acal-lesioned-mmr", coupledMmrRoot));
        assert(lesionedMmrRoot != coupledMmrRoot);

        uint64 seedCount = 20;
        uint64 mmrSize = 38; // 2 * 20 - popcount(20) = 38
        uint256 welchPValueFp = 1_250; // p = 0.001250 (< 0.05 = 50_000 em escala 1e6)

        bytes32 profileDigest = keccak256(
            abi.encode(
                keccak256("arkhe:agievm:acal-profile-digest:v1"),
                keccak256(bytes("acal-agievm-gwt-hot-v1")),
                keccak256(bytes("lesion_attention_schema")),
                uint256(seedCount),
                welchPValueFp,
                coupledMmrRoot,
                lesionedMmrRoot,
                keccak256(bytes("DERIVADO"))
            )
        );

        bytes32 tenantHash = keccak256(bytes("arkhe-agievm"));
        bytes32 streamHash = keccak256(bytes("acal-ablation-v1"));

        vm.warp(1_700_000_500);
        vm.expectEmit(true, true, true, true, address(anchor));
        emit CheckpointAnchored(
            tenantHash,
            streamHash,
            seedCount,
            mmrSize,
            coupledMmrRoot,
            profileDigest,
            lesionedMmrRoot,
            lastReceiptHash,
            1_700_000_500,
            submitter
        );

        vm.prank(submitter);
        anchor.anchorCheckpoint(
            tenantHash, streamHash, seedCount, mmrSize, coupledMmrRoot, profileDigest, lesionedMmrRoot, lastReceiptHash
        );

        // Verifica layout ABI estático de 256 bytes preservando o `profileDigest` de ablação ACAL.
        (bool ok, bytes memory raw) = address(anchor)
            .staticcall(
                abi.encodeWithSignature("getCheckpoint(bytes32,bytes32,uint64)", tenantHash, streamHash, seedCount)
            );
        assert(ok);
        assert(raw.length == 256);

        (
            uint64 decLeafCount,
            uint64 decMmrSize,
            bytes32 decRoot,
            bytes32 decProfileDigest,
            bytes32 decCoveredUpTo,
            bytes32 decReceiptHash,
            uint64 decAnchoredAt,
            address decSubmitter
        ) = abi.decode(raw, (uint64, uint64, bytes32, bytes32, bytes32, bytes32, uint64, address));

        assert(decLeafCount == seedCount);
        assert(decMmrSize == mmrSize);
        assert(decRoot == coupledMmrRoot);
        assert(decProfileDigest == profileDigest);
        assert(decCoveredUpTo == lesionedMmrRoot);
        assert(decReceiptHash == lastReceiptHash);
        assert(decAnchoredAt == 1_700_000_500);
        assert(decSubmitter == submitter);

        // Paridade de replay determinístico via `IChatModel.replay()` permanece intacta após ancoragem do checkpoint.
        assert(anchor.sequence() == 2);
        assert(anchor.mmrRoot() == coupledMmrRoot);
        WormGraphReceiptAnchor.AnchoredReceipt memory stored1 = anchor.getReceipt(1);
        WormGraphReceiptAnchor.AnchoredReceipt memory stored2 = anchor.getReceipt(2);
        IChatModel.Answer memory replayed1 = mockModel.replay(PROMPT_1, stored1.chatSeed);
        IChatModel.Answer memory replayed2 = mockModel.replay(PROMPT_2, stored2.chatSeed);
        assert(replayed1.seed == stored1.chatSeed);
        assert(keccak256(replayed1.reply) == res1.replyHash);
        assert(replayed2.seed == stored2.chatSeed);
        assert(keccak256(replayed2.reply) == res2.replyHash);

        // Reenvio idêntico é idempotente; adulteração de `profileDigest` reverte fail-closed.
        vm.recordLogs();
        vm.prank(submitter);
        anchor.anchorCheckpoint(
            tenantHash, streamHash, seedCount, mmrSize, coupledMmrRoot, profileDigest, lesionedMmrRoot, lastReceiptHash
        );
        assert(vm.getRecordedLogs().length == 0);

        bytes32 forgedProfileDigest = keccak256("forged-acal-profile-digest");
        vm.prank(submitter);
        vm.expectRevert(WormGraphReceiptAnchor.ConflictingCheckpoint.selector);
        anchor.anchorCheckpoint(
            tenantHash,
            streamHash,
            seedCount,
            mmrSize,
            coupledMmrRoot,
            forgedProfileDigest,
            lesionedMmrRoot,
            lastReceiptHash
        );
    }

    /// 10. Tentativas de re-ancoragem/bifurcação (`DuplicateReceipt`) e hash nulo (`InvalidReceiptHash`)
    ///     revertem fail-closed preservando `sequence`, `latestReceiptHash`, cadeia `parentHash` e `mmrRoot`.
    function testRevertsDuplicateReceiptAndPreservesAppendOnlyParentChain() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Ancora recibo 1 via ActionGate.
        bytes memory sig1 = _signAction(SIGNER_PK, PROPOSAL_1, MODEL_ID, 1, PROMPT_1);
        ActionGate.GateResult memory res1 = gate.executeAction(
            PROPOSAL_1,
            MODEL_ID,
            1,
            PROMPT_1,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res1.approved);

        // Ancora recibo 2 via ActionGate.
        bytes memory sig2 = _signAction(SIGNER_PK, PROPOSAL_2, MODEL_ID, 2, PROMPT_2);
        ActionGate.GateResult memory res2 = gate.executeAction(
            PROPOSAL_2,
            MODEL_ID,
            2,
            PROMPT_2,
            sig2,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res2.approved);

        IWormGraphReceiptAnchor iAnchor = anchor;
        IWormGraphReceiptAnchor.AnchoredReceipt memory before1 = iAnchor.getReceipt(1);
        IWormGraphReceiptAnchor.AnchoredReceipt memory before2 = iAnchor.getReceipt(2);
        bytes32 mmrBefore = iAnchor.mmrRoot();

        assert(iAnchor.sequence() == 2);
        assert(before1.sequence == 1);
        assert(before1.receiptHash != bytes32(0));
        assert(before1.parentHash == bytes32(0));
        assert(before2.sequence == 2);
        assert(before2.receiptHash != bytes32(0));
        assert(before2.receiptHash != before1.receiptHash);
        assert(before2.parentHash == before1.receiptHash);
        assert(iAnchor.latestReceiptHash() == before2.receiptHash);
        assert(mmrBefore == before2.mmrRoot);
        assert(iAnchor.sequenceByReceiptHash(before1.receiptHash) == 1);
        assert(iAnchor.sequenceByReceiptHash(before2.receiptHash) == 2);

        // Tentativa de re-ancoragem/bifurcação do recibo 1 reverte com DuplicateReceipt sem emitir eventos.
        vm.recordLogs();
        vm.prank(address(gate));
        vm.expectRevert(WormGraphReceiptAnchor.DuplicateReceipt.selector);
        anchor.anchorReceipt(before1.receiptHash, MODEL_ID, keccak256("fork-seed-1"));
        assert(vm.getRecordedLogs().length == 0);

        // Tentativa de re-ancoragem da cabeça atual (recibo 2) também reverte com DuplicateReceipt.
        vm.recordLogs();
        vm.prank(address(gate));
        vm.expectRevert(WormGraphReceiptAnchor.DuplicateReceipt.selector);
        anchor.anchorReceipt(before2.receiptHash, MODEL_ID, keccak256("fork-seed-2"));
        assert(vm.getRecordedLogs().length == 0);

        // Tentativa de ancorar receiptHash nulo reverte com InvalidReceiptHash sem emitir eventos.
        vm.recordLogs();
        vm.prank(address(gate));
        vm.expectRevert(WormGraphReceiptAnchor.InvalidReceiptHash.selector);
        anchor.anchorReceipt(bytes32(0), MODEL_ID, keccak256("zero-hash-seed"));
        assert(vm.getRecordedLogs().length == 0);

        // Verifica imutabilidade integral do estado append-only após todas as tentativas revertidas.
        assert(iAnchor.sequence() == 2);
        assert(iAnchor.latestReceiptHash() == before2.receiptHash);
        assert(iAnchor.mmrRoot() == mmrBefore);
        assert(iAnchor.sequenceByReceiptHash(before1.receiptHash) == 1);
        assert(iAnchor.sequenceByReceiptHash(before2.receiptHash) == 2);
        assert(iAnchor.sequenceByReceiptHash(bytes32(0)) == 0);

        IWormGraphReceiptAnchor.AnchoredReceipt memory after1 = anchor.getReceipt(1);
        assert(after1.receiptHash == before1.receiptHash);
        assert(after1.parentHash == bytes32(0));
        assert(after1.modelId == before1.modelId);
        assert(after1.chatSeed == before1.chatSeed);
        assert(after1.sequence == 1);
        assert(after1.mmrRoot == before1.mmrRoot);

        IWormGraphReceiptAnchor.AnchoredReceipt memory after2 = anchor.getReceipt(2);
        assert(after2.receiptHash == before2.receiptHash);
        assert(after2.parentHash == before1.receiptHash);
        assert(after2.modelId == before2.modelId);
        assert(after2.chatSeed == before2.chatSeed);
        assert(after2.sequence == 2);
        assert(after2.mmrRoot == before2.mmrRoot);

        IWormGraphReceiptAnchor.AnchoredReceipt memory absent3 = anchor.getReceipt(3);
        assert(absent3.sequence == 0);
        assert(absent3.receiptHash == bytes32(0));

        // Continuidade append-only: um terceiro recibo novo encadeia corretamente sobre o recibo 2.
        bytes memory sig3 = _signAction(SIGNER_PK, PROPOSAL_3, MODEL_ID, 3, PROMPT_3);
        ActionGate.GateResult memory res3 = gate.executeAction(
            PROPOSAL_3,
            MODEL_ID,
            3,
            PROMPT_3,
            sig3,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assert(res3.approved);

        IWormGraphReceiptAnchor.AnchoredReceipt memory stored3 = anchor.getReceipt(3);
        assert(iAnchor.sequence() == 3);
        assert(stored3.sequence == 3);
        assert(stored3.parentHash == before2.receiptHash);
        assert(iAnchor.latestReceiptHash() == stored3.receiptHash);
        assert(iAnchor.mmrRoot() == keccak256(abi.encodePacked(mmrBefore, stored3.receiptHash)));
    }
}
