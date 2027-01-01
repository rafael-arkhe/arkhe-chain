// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {EIP1271Verifier} from "../src/EIP1271Verifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {IPqcTransitionAware, PqcTransitionPolicy} from "../src/IPqcTransitionPolicy.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {ISignatureVerifier} from "../src/ISignatureVerifier.sol";
import {IWinterfellStarkVerifier} from "../src/IWinterfellStarkVerifier.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {P256Verifier} from "../src/P256Verifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SignatureVerifierRouter} from "../src/SignatureVerifierRouter.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

interface VmPqcTransition {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function warp(uint256 newTimestamp) external;
}

/// @notice Stub determinístico de `IWinterfellStarkVerifier` para testar a costura do `PqStarkVerifierAdapter`.
contract MockWinterfellStarkVerifier is IWinterfellStarkVerifier {
    bytes32 public immutable override pinnedImageId;
    uint32 public immutable override minSecurityBits;
    bool public approveProofs = true;

    constructor(bytes32 imageId_, uint32 minSecurityBits_) {
        pinnedImageId = imageId_;
        minSecurityBits = minSecurityBits_;
    }

    function setApproveProofs(bool approve_) external {
        approveProofs = approve_;
    }

    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (proofEnvelope.length < 48 || publicInputs.length != 2) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (!approveProofs) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return (true, ReasonCodes.APPROVED);
    }
}

/// @notice Verificador Ed25519 stub para compor o `SignatureVerifierRouter` nos testes de transição PQC.
contract MockEd25519TransitionVerifier is ISignatureVerifier {
    function verify(bytes32, bytes calldata signature, bytes calldata pubkey, bytes32 signatureScheme)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        if (signature.length == 64 && pubkey.length == 32) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }
}

/// @title PqcTransitionRouterTest
/// @notice Testes consumidores da janela de transição PQC (Lote 2B) no `SignatureVerifierRouter`,
///         `ECDSAVerifier`, `P256Verifier`, `PqStarkVerifierAdapter` e `ActionGate` (preservando S1/S2/S3).
contract PqcTransitionRouterTest {
    VmPqcTransition private constant vm = VmPqcTransition(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xB0B;
    address private constant GUARDIAN = address(0x60A2D1A4);
    bytes32 private constant IMAGE_ID = keccak256("arkhe-pq-stark-air-v1");
    bytes32 private constant GATE_VERSION = keccak256("agievm-pqc-2b-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-pqc-transition");
    bytes32 private constant MODEL_ID = keccak256("chatevm-pqc-v1");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-pqc-001");
    bytes private constant PROMPT = bytes("verificar janela de transicao PQC");
    bytes private constant DEFAULT_REPLY = bytes("resposta-pqc-hibrida-aprovada");

    ECDSAVerifier private ecdsaVerifier;
    EIP1271Verifier private eip1271Verifier;
    P256Verifier private p256Verifier;
    MockEd25519TransitionVerifier private ed25519Verifier;
    MockWinterfellStarkVerifier private winterfellVerifier;
    PqStarkVerifierAdapter private pqStarkAdapter;
    SignatureVerifierRouter private router;

    AegisPolicyRegistry private policyRegistry;
    SafetyPlane private safetyPlane;
    ModelRegistry private modelRegistry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private signer;

    function setUp() public {
        vm.warp(1_750_000_000);
        signer = vm.addr(SIGNER_PK);

        ecdsaVerifier = new ECDSAVerifier();
        eip1271Verifier = new EIP1271Verifier(0);
        p256Verifier = new P256Verifier();
        ed25519Verifier = new MockEd25519TransitionVerifier();
        winterfellVerifier = new MockWinterfellStarkVerifier(IMAGE_ID, 128);
        pqStarkAdapter = new PqStarkVerifierAdapter(address(this), IMAGE_ID, 128, address(winterfellVerifier));

        router = new SignatureVerifierRouter(ecdsaVerifier, eip1271Verifier, p256Verifier, ed25519Verifier);
        router.setPqStarkVerifierAdapter(pqStarkAdapter);

        policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-pqc-2b"),
            uint64(PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP + 365 days),
            keccak256("policy-pqc-doc")
        );
        safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setGuardianAi(IGuardianHierarchy.GuardianRole.ALPHA, GUARDIAN);
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: 1,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("policy-pqc-doc"),
                activatedAt: 0
            })
        );
        safetyPlane.setWindowConfig(60, 100);
        safetyPlane.setModelWindowBudget(MODEL_ID, 100);

        modelRegistry = new ModelRegistry();
        mockModel = new MockChatModel("mock-pqc-model", DEFAULT_REPLY, keccak256("salt-pqc"));
        modelRegistry.setModel(MODEL_ID, address(mockModel));
        safetyPlane.setModelAllowed(MODEL_ID, true);

        gate = new ActionGate(safetyPlane, router, modelRegistry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());
        gate.setVerifier(ReasonCodes.SCHEME_P256_SECP256R1, address(router));
        gate.setVerifier(ReasonCodes.SCHEME_ED25519, address(router));
        gate.setVerifier(PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID, address(router));
        safetyPlane.setAuthorizedGate(address(gate));
    }

    function _signEcdsa(bytes32 digest) internal returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _validStarkEnvelope() internal pure returns (bytes memory) {
        return abi.encodePacked(IMAGE_ID, bytes16(0x0102030405060708090a0b0c0d0e0f10));
    }

    function test_classical_verifiers_expose_legacy_classification_and_2028_cutoff() public view {
        assert(IPqcTransitionAware(address(ecdsaVerifier)).isClassicalLegacyVerifier());
        assert(IPqcTransitionAware(address(p256Verifier)).isClassicalLegacyVerifier());
        assert(!router.isClassicalLegacyVerifier());

        uint64 cutoff = PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP;
        assert(cutoff == 1_830_297_600);
        assert(ecdsaVerifier.pqcCutoffTimestamp() == cutoff);
        assert(p256Verifier.pqcCutoffTimestamp() == cutoff);
        assert(ecdsaVerifier.pqcTransitionStatus(cutoff - 1) == PqcTransitionPolicy.STATUS_LEGACY_DEPRECATED);
        assert(ecdsaVerifier.pqcTransitionStatus(cutoff) == PqcTransitionPolicy.STATUS_DISALLOWED_POST_CUTOFF);
        assert(p256Verifier.pqcTransitionStatus(cutoff) == PqcTransitionPolicy.STATUS_DISALLOWED_POST_CUTOFF);
    }

    function test_post_cutoff_rejects_isolated_classical_and_never_calls_chat() public {
        vm.warp(PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP);

        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, 1);
        bytes memory sig = _signEcdsa(digest);
        bytes memory pk = abi.encodePacked(signer);

        // Roteador rejeita ECDSA isolado pós-corte fail-closed.
        (bool ok, bytes32 reason) = router.verify(digest, sig, pk, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assert(!ok);
        assert(reason == PqcTransitionPolicy.REJECTED_CLASSICAL_ALGORITHM_DISALLOWED);

        // Roteador também rejeita Ed25519 isolado pós-corte fail-closed.
        (bool edOk, bytes32 edReason) = router.verify(digest, new bytes(64), new bytes(32), ReasonCodes.SCHEME_ED25519);
        assert(!edOk);
        assert(edReason == PqcTransitionPolicy.REJECTED_CLASSICAL_ALGORITHM_DISALLOWED);

        // Invariante S1/S2: ActionGate rejeitado NUNCA chama IChatModel.chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 0);
        ActionGate.GateResult memory res =
            gate.proposeAndExecute(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, pk, ReasonCodes.SCHEME_ECDSA_SECP256K1);
        assert(!res.approved);
        assert(res.reasonCode == PqcTransitionPolicy.REJECTED_CLASSICAL_ALGORITHM_DISALLOWED);
    }

    function test_post_cutoff_approves_pq_stark_hybrid_path() public {
        vm.warp(PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP);

        bytes32 digest = gate.computeMessageHash(PROPOSAL_HASH, MODEL_ID, 1, PROMPT, 1);
        bytes memory classicalSig = _signEcdsa(digest);
        bytes memory pk = abi.encodePacked(signer);

        bytes32[] memory publicInputs = new bytes32[](2);
        publicInputs[0] = digest;
        publicInputs[1] = keccak256("pqc-witness-state");

        bytes memory hybridSig =
            abi.encode(ReasonCodes.SCHEME_ECDSA_SECP256K1, classicalSig, _validStarkEnvelope(), publicInputs);

        (bool ok, bytes32 reason) = router.verify(digest, hybridSig, pk, PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID);
        assert(ok);
        assert(reason == ReasonCodes.APPROVED);

        // Invariante S3: rota híbrida válida aprova e chama IChatModel.chat() exatamente 1 vez.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory res = gate.proposeAndExecute(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, hybridSig, pk, PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID
        );
        assert(res.approved);
        assert(res.reasonCode == ReasonCodes.APPROVED);
    }

    function test_hybrid_path_fails_closed_when_stark_proof_invalid_or_adapter_unset() public {
        vm.warp(PqcTransitionPolicy.DEFAULT_PQC_CUTOFF_TIMESTAMP);

        bytes32 digest = keccak256("pqc-hybrid-negative");
        bytes memory classicalSig = _signEcdsa(digest);
        bytes memory pk = abi.encodePacked(signer);

        bytes32[] memory publicInputs = new bytes32[](2);
        publicInputs[0] = digest;
        publicInputs[1] = keccak256("state");

        bytes memory hybridSig =
            abi.encode(ReasonCodes.SCHEME_ECDSA_SECP256K1, classicalSig, _validStarkEnvelope(), publicInputs);

        winterfellVerifier.setApproveProofs(false);
        (bool okInvalid, bytes32 reasonInvalid) =
            router.verify(digest, hybridSig, pk, PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID);
        assert(!okInvalid);
        assert(reasonInvalid == ReasonCodes.REJECTED_INVALID_PROOF);

        winterfellVerifier.setApproveProofs(true);
        router.setPqStarkVerifierAdapter(PqStarkVerifierAdapter(address(0)));
        (bool okUnset, bytes32 reasonUnset) =
            router.verify(digest, hybridSig, pk, PqcTransitionPolicy.SCHEME_PQ_STARK_HYBRID);
        assert(!okUnset);
        assert(reasonUnset == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
    }
}
