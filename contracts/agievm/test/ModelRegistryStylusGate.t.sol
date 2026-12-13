// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "../src/IChatModel.sol";
import {IStylusMetacognitiveGate} from "../src/IStylusMetacognitiveGate.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface VmStylus {
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
}

/// @title MockStylusMetacognitiveGate
/// @notice Mock local da interface `IStylusMetacognitiveGate` para testes unitários Foundry
///         sem necessidade de Nitro Stylus devnode.
contract MockStylusMetacognitiveGate is IStylusMetacognitiveGate {
    uint8 internal constant STATUS_AUTHORIZED = 0;
    uint8 internal constant STATUS_INVALID_SIGNATURE = 1;
    uint8 internal constant STATUS_UNAUTHORIZED_SIGNER = 2;

    ModelRegistry public registry;
    bytes32 public authorizedSigner;
    bytes32 public activeModelHash;
    bytes32 public activeModelId;
    uint64 public cumulativeDeltaNormFp;
    uint64 public ledgerCount;
    bool public rejectNextSignature;

    struct LedgerEntry {
        bool approved;
        uint8 statusCode;
        uint64 recomputedDeltaNormFp;
        bytes32 modelHashAfter;
        bytes32 proofHash;
    }

    mapping(uint64 => LedgerEntry) private _ledger;

    function initialize(
        address model_registry,
        bytes32[3] calldata init_hashes,
        uint64[5] calldata,
        bytes calldata
    ) external override {
        registry = ModelRegistry(model_registry);
        authorizedSigner = init_hashes[0];
        activeModelHash = init_hashes[1];
        activeModelId = init_hashes[2];
    }

    function setRejectNextSignature(bool reject) external {
        rejectNextSignature = reject;
    }

    function verify(
        bytes32,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signature_scheme
    ) external view override returns (bool, bytes32) {
        if (signature_scheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (rejectNextSignature || signature.length != 64 || pubkey.length != 32) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }
        return (true, ReasonCodes.APPROVED);
    }

    function submitTransition(
        bytes32[3] calldata ids_and_predecessor,
        address target_model_address,
        bytes calldata,
        uint64[4] calldata metrics_fp,
        bytes calldata,
        bytes calldata weights_after_packed,
        bytes32 signer_pubkey,
        bytes calldata signature
    )
        external
        override
        returns (
            bool approved,
            uint8 statusCode,
            uint64 recomputedDeltaNormFp,
            bytes32 modelHashAfter,
            bytes32 proofHash
        )
    {
        if (signer_pubkey != authorizedSigner) {
            return (false, STATUS_UNAUTHORIZED_SIGNER, 0, activeModelHash, bytes32(0));
        }
        if (rejectNextSignature || signature.length != 64) {
            return (false, STATUS_INVALID_SIGNATURE, 0, activeModelHash, bytes32(0));
        }

        bytes32 modelIdAfter = ids_and_predecessor[1];
        recomputedDeltaNormFp = metrics_fp[0];
        modelHashAfter = keccak256(weights_after_packed);
        cumulativeDeltaNormFp += recomputedDeltaNormFp;
        proofHash = keccak256(
            abi.encodePacked(ledgerCount, ids_and_predecessor[0], modelIdAfter, modelHashAfter, recomputedDeltaNormFp)
        );

        _ledger[ledgerCount] = LedgerEntry({
            approved: true,
            statusCode: STATUS_AUTHORIZED,
            recomputedDeltaNormFp: recomputedDeltaNormFp,
            modelHashAfter: modelHashAfter,
            proofHash: proofHash
        });
        ledgerCount += 1;
        activeModelHash = modelHashAfter;
        activeModelId = modelIdAfter;

        registry.registerModel(modelIdAfter, target_model_address);

        return (true, STATUS_AUTHORIZED, recomputedDeltaNormFp, modelHashAfter, proofHash);
    }

    function getState() external view override returns (bytes32[3] memory, uint64[2] memory, address) {
        return (
            [activeModelHash, activeModelId, authorizedSigner],
            [cumulativeDeltaNormFp, ledgerCount],
            address(registry)
        );
    }

    function getLedgerEntry(uint64 sequence)
        external
        view
        override
        returns (bool, uint8, uint64, bytes32, bytes32)
    {
        LedgerEntry memory e = _ledger[sequence];
        return (e.approved, e.statusCode, e.recomputedDeltaNormFp, e.modelHashAfter, e.proofHash);
    }
}

/// @title ModelRegistryStylusGateTest
/// @notice Testes Foundry validando governança exclusiva via Stylus gate, registro append-only
///         e preservação determinística de `replay(bytes,bytes32)` para versões históricas.
contract ModelRegistryStylusGateTest {
    VmStylus private constant vm = VmStylus(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant SIGNER_PUBKEY = keccak256("ed25519-operator-pubkey");
    bytes32 private constant MODEL_ID_V1 = keccak256("arkhe-model-v1");
    bytes32 private constant MODEL_ID_V2 = keccak256("arkhe-model-v2");
    bytes32 private constant MODEL_ID_V3 = keccak256("arkhe-model-v3");

    bytes private constant PROMPT = bytes("auditoria replay historico");
    bytes private constant REPLY_V1 = bytes("resposta-modelo-v1");
    bytes private constant REPLY_V2 = bytes("resposta-modelo-v2");
    bytes private constant REPLY_V3 = bytes("resposta-modelo-v3");
    bytes32 private constant SEED_V1 = keccak256("seed-v1");
    bytes32 private constant SEED_V2 = keccak256("seed-v2");
    bytes32 private constant SEED_V3 = keccak256("seed-v3");

    ModelRegistry private registry;
    MockStylusMetacognitiveGate private stylusGate;
    MockChatModel private modelV1;
    MockChatModel private modelV2;
    MockChatModel private modelV3;

    function setUp() public {
        registry = new ModelRegistry();
        stylusGate = new MockStylusMetacognitiveGate();

        modelV1 = new MockChatModel("arkhe-v1", REPLY_V1, keccak256("salt-v1"));
        modelV1.setFixedSeed(true, SEED_V1);

        modelV2 = new MockChatModel("arkhe-v2", REPLY_V2, keccak256("salt-v2"));
        modelV2.setFixedSeed(true, SEED_V2);

        modelV3 = new MockChatModel("arkhe-v3", REPLY_V3, keccak256("salt-v3"));
        modelV3.setFixedSeed(true, SEED_V3);

        // Registro de bootstrap (v1) antes da vinculação definitiva do Stylus gate.
        registry.setModel(MODEL_ID_V1, address(modelV1));

        uint64[5] memory policy = [uint64(5_000_000), uint64(800_000), uint64(150_000), uint64(10_000_000), uint64(1)];
        stylusGate.initialize(
            address(registry),
            [SIGNER_PUBKEY, keccak256("weights-v1"), MODEL_ID_V1],
            policy,
            abi.encodePacked(keccak256("lifelong_projector.encoder"))
        );

        registry.setGateAdapter(address(stylusGate));
    }

    /// 1. Bloqueia chamadas diretas a registerModel/setModel por endereços que não sejam o Stylus gate.
    function test_blocks_direct_calls_from_non_gate_addresses() public {
        // Endereço arbitrário não pode chamar registerModel.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_ID_V2, address(modelV2));

        // Mesmo o deployer original não pode chamar registerModel nem setModel após setGateAdapter.
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_ID_V2, address(modelV2));

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_ID_V2, address(modelV2));

        // Vinculação do Stylus gate é única e não pode ser reescrita.
        vm.expectRevert(ModelRegistry.GateAdapterAlreadySet.selector);
        registry.setGateAdapter(address(0xCAFE));
    }

    /// 2. Avança activeModelId em transições aprovadas pelo Stylus gate e preserva todo histórico para replay().
    function test_stylus_gate_advances_active_model_and_preserves_historical_replay() public {
        bytes memory dummySig = new bytes(64);
        assert(registry.activeModelId() == MODEL_ID_V1);
        assert(registry.modelCount() == 1);

        // Transição v1 -> v2 via Stylus gate.
        (bool ok2, uint8 status2,,,) = stylusGate.submitTransition(
            [keccak256("prop-2"), MODEL_ID_V2, keccak256("weights-v1")],
            address(modelV2),
            bytes("lifelong_projector.encoder"),
            [uint64(1_000_000), uint64(250_000), uint64(20_000), uint64(1)],
            bytes("w1"),
            bytes("w2"),
            SIGNER_PUBKEY,
            dummySig
        );
        assert(ok2);
        assert(status2 == 0);
        assert(registry.activeModelId() == MODEL_ID_V2);
        (, address activeModel2) = registry.resolveActive();
        assert(activeModel2 == address(modelV2));
        assert(registry.modelCount() == 2);

        // Transição v2 -> v3 via Stylus gate.
        (bool ok3, uint8 status3,,,) = stylusGate.submitTransition(
            [keccak256("prop-3"), MODEL_ID_V3, keccak256("w2")],
            address(modelV3),
            bytes("lifelong_projector.encoder"),
            [uint64(1_500_000), uint64(300_000), uint64(30_000), uint64(2)],
            bytes("w2"),
            bytes("w3"),
            SIGNER_PUBKEY,
            dummySig
        );
        assert(ok3);
        assert(status3 == 0);
        assert(registry.activeModelId() == MODEL_ID_V3);
        (, address activeModel3) = registry.resolveActive();
        assert(activeModel3 == address(modelV3));
        assert(registry.modelCount() == 3);
        assert(registry.modelIdAt(0) == MODEL_ID_V1);
        assert(registry.modelIdAt(1) == MODEL_ID_V2);
        assert(registry.modelIdAt(2) == MODEL_ID_V3);

        // Todas as entradas históricas model_id -> address permanecem intactas e determinísticas para replay().
        address resolvedV1 = registry.resolve(MODEL_ID_V1);
        address resolvedV2 = registry.resolve(MODEL_ID_V2);
        address resolvedV3 = registry.resolve(MODEL_ID_V3);
        assert(resolvedV1 == address(modelV1));
        assert(resolvedV2 == address(modelV2));
        assert(resolvedV3 == address(modelV3));

        IChatModel.Answer memory replayV1 = IChatModel(resolvedV1).replay(PROMPT, SEED_V1);
        assert(keccak256(replayV1.reply) == keccak256(REPLY_V1));
        assert(replayV1.seed == SEED_V1);

        IChatModel.Answer memory replayV2 = IChatModel(resolvedV2).replay(PROMPT, SEED_V2);
        assert(keccak256(replayV2.reply) == keccak256(REPLY_V2));
        assert(replayV2.seed == SEED_V2);

        IChatModel.Answer memory replayV3 = IChatModel(resolvedV3).replay(PROMPT, SEED_V3);
        assert(keccak256(replayV3.reply) == keccak256(REPLY_V3));
        assert(replayV3.seed == SEED_V3);
    }

    /// 3. Registro estritamente append-only impede sobrescrever um modelId já existente.
    function test_append_only_rejects_duplicate_model_id_even_from_stylus_gate() public {
        vm.prank(address(stylusGate));
        vm.expectRevert(
            abi.encodeWithSelector(ModelRegistry.ModelAlreadyRegistered.selector, MODEL_ID_V1)
        );
        registry.registerModel(MODEL_ID_V1, address(modelV2));

        // Mapeamento original de MODEL_ID_V1 permanece inalterado.
        assert(registry.resolve(MODEL_ID_V1) == address(modelV1));
    }

    /// 4. Rejeição de assinatura no Stylus gate não muta o ModelRegistry nem o ledger.
    function test_invalid_signature_does_not_mutate_registry_or_state() public {
        stylusGate.setRejectNextSignature(true);

        (bool ok, uint8 status,,,) = stylusGate.submitTransition(
            [keccak256("prop-bad"), MODEL_ID_V2, keccak256("weights-v1")],
            address(modelV2),
            bytes("lifelong_projector.encoder"),
            [uint64(1_000_000), uint64(250_000), uint64(20_000), uint64(1)],
            bytes("w1"),
            bytes("w2"),
            SIGNER_PUBKEY,
            new bytes(64)
        );

        assert(!ok);
        assert(status == 1);
        assert(registry.activeModelId() == MODEL_ID_V1);
        assert(registry.resolve(MODEL_ID_V2) == address(0));
        assert(registry.modelCount() == 1);
    }
}
