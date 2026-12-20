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

/// @title MockStylusCoprocessor
/// @notice Mock local sem estado de governança da interface `IStylusMetacognitiveGate`
///         para testes unitários Foundry (zero `authorizedSigner`, zero ledger próprio).
contract MockStylusCoprocessor is IStylusMetacognitiveGate {
    uint8 internal constant STATUS_AUTHORIZED = 0;
    uint8 internal constant STATUS_INVALID_SIGNATURE = 1;

    bool public rejectNextSignature;

    function setRejectNextSignature(bool reject) external {
        rejectNextSignature = reject;
    }

    function verify(bytes32, bytes calldata signature, bytes calldata pubkey, bytes32 signature_scheme)
        external
        view
        override
        returns (bool, bytes32)
    {
        if (signature_scheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (rejectNextSignature || signature.length != 64 || pubkey.length != 32) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }
        return (true, ReasonCodes.APPROVED);
    }

    function verifyTransitionInvariants(
        bytes32[3] calldata ids_and_predecessor,
        address target_model_address,
        bytes calldata target_scope,
        uint64[4] calldata metrics_fp,
        uint64[5] calldata policy_fp,
        uint64 current_cumulative_delta_fp,
        bytes calldata,
        bytes calldata weights_after_packed,
        bytes32,
        bytes calldata signature
    )
        external
        view
        override
        returns (
            bool approved,
            uint8 statusCode,
            uint64 recomputedDeltaNormFp,
            bytes32 modelHashAfter,
            bytes32 signingDigest
        )
    {
        signingDigest = keccak256(
            abi.encodePacked(
                ids_and_predecessor[0], ids_and_predecessor[1], target_model_address, target_scope, metrics_fp[0]
            )
        );
        if (rejectNextSignature || signature.length != 64) {
            return (false, STATUS_INVALID_SIGNATURE, 0, bytes32(0), signingDigest);
        }

        recomputedDeltaNormFp = metrics_fp[0];
        modelHashAfter = keccak256(weights_after_packed);
        if (recomputedDeltaNormFp > policy_fp[0] || current_cumulative_delta_fp + recomputedDeltaNormFp > policy_fp[3])
        {
            return (false, 5, recomputedDeltaNormFp, modelHashAfter, signingDigest);
        }

        return (true, STATUS_AUTHORIZED, recomputedDeltaNormFp, modelHashAfter, signingDigest);
    }

    function verifyL2Delta(
        bytes32 model_hash_before,
        bytes32 model_hash_after,
        bytes calldata weights_before_packed,
        bytes calldata weights_after_packed
    ) external pure override returns (bool valid, uint256 recomputedDeltaNormFp) {
        if (
            weights_before_packed.length == 0 || weights_after_packed.length == 0
                || weights_before_packed.length % 8 != 0 || weights_before_packed.length != weights_after_packed.length
        ) {
            return (false, 0);
        }
        if (model_hash_before == bytes32(0) || model_hash_after == bytes32(0)) {
            return (false, 0);
        }
        return (true, 0);
    }
}

/// @title EvmHubCoordinatorMock
/// @notice Simula o hub de governança EVM detentor exclusivo do estado (`authorizedSigner`,
///         ledger, acumulador e permissão sobre `ModelRegistry`), delegando apenas matemática
///         em ponto fixo e Ed25519 ao coprocessador Stylus sem estado.
contract EvmHubCoordinatorMock {
    uint8 internal constant STATUS_UNAUTHORIZED_SIGNER = 2;

    ModelRegistry public immutable registry;
    IStylusMetacognitiveGate public immutable coprocessor;
    bytes32 public immutable authorizedSigner;
    uint64[5] public policyFp;
    uint64 public cumulativeDeltaNormFp;
    uint64 public ledgerCount;

    constructor(
        ModelRegistry registry_,
        IStylusMetacognitiveGate coprocessor_,
        bytes32 authorizedSigner_,
        uint64[5] memory policyFp_
    ) {
        registry = registry_;
        coprocessor = coprocessor_;
        authorizedSigner = authorizedSigner_;
        policyFp = policyFp_;
    }

    function submitTransition(
        bytes32[3] calldata idsAndPredecessor,
        address targetModelAddress,
        bytes calldata targetScope,
        uint64[4] calldata metricsFp,
        bytes calldata weightsBeforePacked,
        bytes calldata weightsAfterPacked,
        bytes32 signerPubkey,
        bytes calldata signature
    ) external returns (bool approved, uint8 statusCode, uint64 recomputedDeltaNormFp, bytes32 modelHashAfter) {
        if (signerPubkey != authorizedSigner) {
            return (false, STATUS_UNAUTHORIZED_SIGNER, 0, bytes32(0));
        }

        (approved, statusCode, recomputedDeltaNormFp, modelHashAfter,) = coprocessor.verifyTransitionInvariants(
            idsAndPredecessor,
            targetModelAddress,
            targetScope,
            metricsFp,
            policyFp,
            cumulativeDeltaNormFp,
            weightsBeforePacked,
            weightsAfterPacked,
            signerPubkey,
            signature
        );

        if (approved) {
            cumulativeDeltaNormFp += recomputedDeltaNormFp;
            ledgerCount += 1;
            registry.registerModel(idsAndPredecessor[1], targetModelAddress, modelHashAfter);
        }
    }
}

/// @title ModelRegistryStylusGateTest
/// @notice Testes Foundry validando governança exclusiva no hub EVM com coprocessador Stylus
///         stateless, registro append-only e preservação determinística de `replay(bytes,bytes32)`.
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
    MockStylusCoprocessor private coprocessor;
    EvmHubCoordinatorMock private hubCoordinator;
    MockChatModel private modelV1;
    MockChatModel private modelV2;
    MockChatModel private modelV3;

    function setUp() public {
        registry = new ModelRegistry();
        coprocessor = new MockStylusCoprocessor();

        modelV1 = new MockChatModel("arkhe-v1", REPLY_V1, keccak256("salt-v1"));
        modelV1.setFixedSeed(true, SEED_V1);

        modelV2 = new MockChatModel("arkhe-v2", REPLY_V2, keccak256("salt-v2"));
        modelV2.setFixedSeed(true, SEED_V2);

        modelV3 = new MockChatModel("arkhe-v3", REPLY_V3, keccak256("salt-v3"));
        modelV3.setFixedSeed(true, SEED_V3);

        // Registro de bootstrap (v1) antes da vinculação definitiva do hub EVM.
        registry.setModel(MODEL_ID_V1, address(modelV1));

        uint64[5] memory policy = [uint64(5_000_000), uint64(800_000), uint64(150_000), uint64(10_000_000), uint64(1)];
        hubCoordinator = new EvmHubCoordinatorMock(registry, coprocessor, SIGNER_PUBKEY, policy);

        registry.setGateAdapter(address(hubCoordinator));
    }

    /// 1. Bloqueia chamadas diretas a registerModel/setModel por endereços que não sejam o hub vinculado.
    function test_blocks_direct_calls_from_non_gate_addresses() public {
        bytes32 preregHash = keccak256("prereg-stylus-gate-v1");

        // Endereço arbitrário (ou o próprio coprocessador stateless) não pode chamar registerModel.
        vm.prank(address(coprocessor));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_ID_V2, address(modelV2), preregHash);

        // Mesmo o deployer original não pode chamar registerModel, setModel, registerModelVersion nem registerModelVersionWithScheme após setGateAdapter.
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_ID_V2, address(modelV2), preregHash);

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_ID_V2, address(modelV2));

        bytes32 schemeId = registry.PROOF_SCHEME_BN254_GROTH16_TEE_V1();

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersion("arkhe-stylus", "2.0.0", address(modelV2), preregHash);

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersionWithScheme("arkhe-stylus", "2.0.0", address(modelV2), schemeId, preregHash);

        vm.prank(address(coprocessor));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersion("arkhe-stylus", "2.0.0", address(modelV2), preregHash);

        vm.prank(address(coprocessor));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModelVersionWithScheme("arkhe-stylus", "2.0.0", address(modelV2), schemeId, preregHash);

        // Vinculação do gate é única e não pode ser reescrita.
        vm.expectRevert(ModelRegistry.GateAdapterAlreadySet.selector);
        registry.setGateAdapter(address(0xCAFE));
    }

    /// 2. Avança activeModelId via hub EVM + coprocessador Stylus stateless e preserva replay() histórico.
    function test_stylus_gate_advances_active_model_and_preserves_historical_replay() public {
        bytes memory dummySig = new bytes(64);
        assert(registry.activeModelId() == MODEL_ID_V1);
        assert(registry.modelCount() == 1);

        // Transição v1 -> v2 via hub EVM consultando coprocessador Stylus stateless.
        (bool ok2, uint8 status2,,) = hubCoordinator.submitTransition(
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
        (, address activeV2) = registry.resolveActive();
        assert(activeV2 == address(modelV2));
        assert(registry.modelCount() == 2);

        // Transição v2 -> v3.
        (bool ok3, uint8 status3,,) = hubCoordinator.submitTransition(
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
        (, address activeV3) = registry.resolveActive();
        assert(activeV3 == address(modelV3));
        assert(registry.modelCount() == 3);
        assert(registry.modelIdAt(0) == MODEL_ID_V1);
        assert(registry.modelIdAt(1) == MODEL_ID_V2);
        assert(registry.modelIdAt(2) == MODEL_ID_V3);

        // Todas as entradas históricas model_id -> address permanecem intactas e determinísticas para replay().
        IChatModel.Answer memory replayV1 = IChatModel(registry.resolve(MODEL_ID_V1)).replay(PROMPT, SEED_V1);
        assert(keccak256(replayV1.reply) == keccak256(REPLY_V1));
        assert(replayV1.seed == SEED_V1);

        IChatModel.Answer memory replayV2 = IChatModel(registry.resolve(MODEL_ID_V2)).replay(PROMPT, SEED_V2);
        assert(keccak256(replayV2.reply) == keccak256(REPLY_V2));
        assert(replayV2.seed == SEED_V2);

        IChatModel.Answer memory replayV3 = IChatModel(registry.resolve(MODEL_ID_V3)).replay(PROMPT, SEED_V3);
        assert(keccak256(replayV3.reply) == keccak256(REPLY_V3));
        assert(replayV3.seed == SEED_V3);
    }

    /// 3. Registro estritamente append-only impede sobrescrever um modelId já existente.
    function test_append_only_rejects_duplicate_model_id_even_from_stylus_gate() public {
        vm.prank(address(hubCoordinator));
        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAlreadyRegistered.selector, MODEL_ID_V1));
        registry.registerModel(MODEL_ID_V1, address(modelV2), keccak256("prereg-stylus-dup"));

        assert(registry.resolve(MODEL_ID_V1) == address(modelV1));
    }

    /// 4. Rejeição de assinatura no coprocessador Stylus stateless não muta o ModelRegistry nem o hub.
    function test_invalid_signature_does_not_mutate_registry_or_state() public {
        coprocessor.setRejectNextSignature(true);

        (bool ok, uint8 status,,) = hubCoordinator.submitTransition(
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
