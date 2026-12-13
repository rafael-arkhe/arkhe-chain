// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IChatModel} from "../src/IChatModel.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {MetacognitiveGateAdapter} from "../src/MetacognitiveGateAdapter.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function expectRevert(bytes4 selector) external;
    function expectRevert(bytes calldata revertData) external;
    function prank(address msgSender) external;
}

/// @notice Simulador determinístico do verificador Stylus Ed25519 para testes unitários no Foundry EVM.
/// @dev A verificação criptográfica Ed25519 real reside no crate Stylus isolado
///      (`contracts/agievm/stylus-ed25519`); este contrato reproduz a interface `ISignatureVerifier`
///      e aceita apenas assinaturas previamente autorizadas para `(messageHash, pubkey)`.
contract MockStylusEd25519Verifier is ISignatureVerifier {
    mapping(bytes32 => bool) private _validSignatures;

    function approveSignature(bytes32 messageHash, bytes calldata signature, bytes32 pubkey) external {
        require(signature.length == 64, "sig length");
        bytes32 key = keccak256(abi.encode(messageHash, signature, pubkey));
        _validSignatures[key] = true;
    }

    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (signature.length != 64 || pubkey.length != 32) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }
        bytes32 pk = bytes32(pubkey);
        bytes32 key = keccak256(abi.encode(messageHash, signature, pk));
        if (_validSignatures[key]) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }
}

contract MetacognitiveGateAdapterTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant SIDECAR_PUBKEY =
        0x11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff;
    bytes32 private constant MODEL_V0 = keccak256("model-v0-genesis");
    bytes32 private constant MODEL_V1 = keccak256("model-v1-ewc");
    bytes32 private constant MODEL_V2 = keccak256("model-v2-ewc");
    bytes32 private constant PROPOSAL_1 = keccak256("proposal-ewc-001");
    bytes32 private constant PROPOSAL_2 = keccak256("proposal-ewc-002");
    bytes32 private constant PROOF_HASH_1 = keccak256("gate-decision-proof-001");
    bytes32 private constant PROOF_HASH_2 = keccak256("gate-decision-proof-002");

    bytes private constant PROMPT = bytes("auditar replay historico");
    bytes private constant REPLY_V0 = bytes("resposta-v0");
    bytes private constant REPLY_V1 = bytes("resposta-v1");
    bytes private constant REPLY_V2 = bytes("resposta-v2");
    bytes32 private constant SEED_V0 = keccak256("seed-v0");
    bytes32 private constant SEED_V1 = keccak256("seed-v1");
    bytes32 private constant SEED_V2 = keccak256("seed-v2");

    MockStylusEd25519Verifier private stylusVerifier;
    ModelRegistry private registry;
    MetacognitiveGateAdapter private adapter;
    MockChatModel private modelV0;
    MockChatModel private modelV1;
    MockChatModel private modelV2;

    function setUp() public {
        stylusVerifier = new MockStylusEd25519Verifier();
        registry = new ModelRegistry();

        modelV0 = new MockChatModel("model-v0", REPLY_V0, keccak256("salt-v0"));
        modelV0.setFixedSeed(true, SEED_V0);
        modelV1 = new MockChatModel("model-v1", REPLY_V1, keccak256("salt-v1"));
        modelV1.setFixedSeed(true, SEED_V1);
        modelV2 = new MockChatModel("model-v2", REPLY_V2, keccak256("salt-v2"));
        modelV2.setFixedSeed(true, SEED_V2);

        // Registra o modelo genesis no bootstrap e vincula permanentemente o adaptador Stage 2.
        registry.setModel(MODEL_V0, address(modelV0));
        adapter = new MetacognitiveGateAdapter(stylusVerifier, registry, SIDECAR_PUBKEY);
        registry.setGateAdapter(address(adapter));
    }

    function _makeSig(bytes32 salt) private pure returns (bytes memory) {
        return abi.encodePacked(keccak256(abi.encode("R", salt)), keccak256(abi.encode("S", salt)));
    }

    function _signAttestation(MetacognitiveGateAdapter.GateAttestation memory att, bytes32 salt)
        private
        returns (bytes memory sig)
    {
        sig = _makeSig(salt);
        bytes32 digest = adapter.computeAttestationDigest(att);
        stylusVerifier.approveSignature(digest, sig, SIDECAR_PUBKEY);
    }

    /// 1. Atestação Ed25519 válida avança activeModelId e mantém histórico imutável para replay().
    function test_valid_attestation_advances_active_model_and_preserves_replay() public {
        MetacognitiveGateAdapter.GateAttestation memory att1 = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V0,
            modelHashAfter: MODEL_V1,
            modelAddress: address(modelV1),
            proofHash: PROOF_HASH_1
        });
        bytes memory sig1 = _signAttestation(att1, bytes32(uint256(1)));

        adapter.commitTransition(att1, sig1);

        assert(registry.activeModelId() == MODEL_V1);
        assert(registry.resolve(MODEL_V1) == address(modelV1));
        assert(registry.resolve(MODEL_V0) == address(modelV0));
        assert(registry.modelCount() == 2);
        assert(registry.modelIdAt(0) == MODEL_V0);
        assert(registry.modelIdAt(1) == MODEL_V1);
        assert(adapter.consumedProposals(PROPOSAL_1));
        assert(adapter.lastProofHash() == PROOF_HASH_1);

        // Avança uma segunda vez para MODEL_V2 e verifica replay histórico de MODEL_V0 e MODEL_V1.
        MetacognitiveGateAdapter.GateAttestation memory att2 = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_2,
            modelHashBefore: MODEL_V1,
            modelHashAfter: MODEL_V2,
            modelAddress: address(modelV2),
            proofHash: PROOF_HASH_2
        });
        bytes memory sig2 = _signAttestation(att2, bytes32(uint256(2)));
        adapter.commitTransition(att2, sig2);

        assert(registry.activeModelId() == MODEL_V2);
        assert(registry.modelCount() == 3);

        // Auditoria de replay() em versões históricas após rotação de activeModelId.
        IChatModel.Answer memory replayV0 = IChatModel(registry.resolve(MODEL_V0)).replay(PROMPT, SEED_V0);
        assert(replayV0.seed == SEED_V0);
        assert(keccak256(replayV0.reply) == keccak256(REPLY_V0));

        IChatModel.Answer memory replayV1 = IChatModel(registry.resolve(MODEL_V1)).replay(PROMPT, SEED_V1);
        assert(replayV1.seed == SEED_V1);
        assert(keccak256(replayV1.reply) == keccak256(REPLY_V1));
    }

    /// 2. Assinatura Ed25519 inválida é rejeitada antes de chamar ModelRegistry.registerModel().
    function test_invalid_ed25519_signature_reverts_before_registry_call() public {
        MetacognitiveGateAdapter.GateAttestation memory att = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V0,
            modelHashAfter: MODEL_V1,
            modelAddress: address(modelV1),
            proofHash: PROOF_HASH_1
        });
        bytes memory badSig = _makeSig(bytes32(uint256(999)));

        vm.expectCall(address(registry), abi.encodeWithSelector(ModelRegistry.registerModel.selector), 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGateAdapter.InvalidAttestationSignature.selector,
                ReasonCodes.REJECTED_INVALID_SIGNATURE
            )
        );
        adapter.commitTransition(att, badSig);

        assert(registry.activeModelId() == MODEL_V0);
        assert(!adapter.consumedProposals(PROPOSAL_1));
    }

    /// 3. Predecessor model_hash_before divergente é rejeitado antes da verificação.
    function test_mismatched_model_hash_before_reverts() public {
        MetacognitiveGateAdapter.GateAttestation memory att = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V1, // Esperado: MODEL_V0
            modelHashAfter: MODEL_V2,
            modelAddress: address(modelV2),
            proofHash: PROOF_HASH_1
        });
        bytes memory sig = _signAttestation(att, bytes32(uint256(3)));

        vm.expectCall(address(registry), abi.encodeWithSelector(ModelRegistry.registerModel.selector), 0);
        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGateAdapter.PredecessorMismatch.selector, MODEL_V0, MODEL_V1
            )
        );
        adapter.commitTransition(att, sig);
    }

    /// 4. Replay de proposal_id já consumido é rejeitado.
    function test_replayed_proposal_id_reverts() public {
        MetacognitiveGateAdapter.GateAttestation memory att1 = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V0,
            modelHashAfter: MODEL_V1,
            modelAddress: address(modelV1),
            proofHash: PROOF_HASH_1
        });
        bytes memory sig1 = _signAttestation(att1, bytes32(uint256(4)));
        adapter.commitTransition(att1, sig1);

        // Tenta reutilizar o mesmo PROPOSAL_1 encadeando corretamente a partir de MODEL_V1.
        MetacognitiveGateAdapter.GateAttestation memory replayAtt = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V1,
            modelHashAfter: MODEL_V2,
            modelAddress: address(modelV2),
            proofHash: PROOF_HASH_2
        });
        bytes memory sigReplay = _signAttestation(replayAtt, bytes32(uint256(5)));

        vm.expectCall(address(registry), abi.encodeWithSelector(ModelRegistry.registerModel.selector), 0);
        vm.expectRevert(
            abi.encodeWithSelector(MetacognitiveGateAdapter.ProposalAlreadyConsumed.selector, PROPOSAL_1)
        );
        adapter.commitTransition(replayAtt, sigReplay);
    }

    /// 5. Adulteração de proofHash invalida o digest separado por domínio e rejeita a assinatura.
    function test_tampered_proof_hash_invalidates_signature() public {
        MetacognitiveGateAdapter.GateAttestation memory signedAtt = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V0,
            modelHashAfter: MODEL_V1,
            modelAddress: address(modelV1),
            proofHash: PROOF_HASH_1
        });
        bytes memory sig = _signAttestation(signedAtt, bytes32(uint256(6)));

        // Modifica apenas proofHash após assinatura do sidecar.
        signedAtt.proofHash = PROOF_HASH_2;

        vm.expectRevert(
            abi.encodeWithSelector(
                MetacognitiveGateAdapter.InvalidAttestationSignature.selector,
                ReasonCodes.REJECTED_INVALID_SIGNATURE
            )
        );
        adapter.commitTransition(signedAtt, sig);
    }

    /// 6. ModelRegistry bloqueia mutação direta após vinculação do gateAdapter e rejeita sobrescrita.
    function test_model_registry_enforces_adapter_exclusivity_and_immutability() public {
        // Nem mesmo o deployer pode chamar setModel() ou registerModel() após setGateAdapter().
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.setModel(MODEL_V1, address(modelV1));

        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_V1, address(modelV1));

        // Outro endereço também é bloqueado.
        vm.prank(address(0xBEEF));
        vm.expectRevert(ModelRegistry.Unauthorized.selector);
        registry.registerModel(MODEL_V1, address(modelV1));

        // setGateAdapter() não pode ser reconfigurado.
        vm.expectRevert(ModelRegistry.GateAdapterAlreadySet.selector);
        registry.setGateAdapter(address(0xCAFE));

        // Tentar re-registrar um modelId histórico (MODEL_V0) mesmo com atestação válida reverte.
        MetacognitiveGateAdapter.GateAttestation memory att1 = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_1,
            modelHashBefore: MODEL_V0,
            modelHashAfter: MODEL_V1,
            modelAddress: address(modelV1),
            proofHash: PROOF_HASH_1
        });
        adapter.commitTransition(att1, _signAttestation(att1, bytes32(uint256(7))));

        MetacognitiveGateAdapter.GateAttestation memory overwriteAtt = MetacognitiveGateAdapter.GateAttestation({
            proposalId: PROPOSAL_2,
            modelHashBefore: MODEL_V1,
            modelHashAfter: MODEL_V0,
            modelAddress: address(modelV2),
            proofHash: PROOF_HASH_2
        });
        bytes memory sigOverwrite = _signAttestation(overwriteAtt, bytes32(uint256(8)));

        vm.expectRevert(abi.encodeWithSelector(ModelRegistry.ModelAlreadyRegistered.selector, MODEL_V0));
        adapter.commitTransition(overwriteAtt, sigOverwrite);

        // MODEL_V0 permanece intacto apontando para modelV0.
        assert(registry.resolve(MODEL_V0) == address(modelV0));
    }
}
