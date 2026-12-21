// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {WavsSgxTeeVerifier} from "../src/WavsSgxTeeVerifier.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";
import {MockWinterfellStarkVerifier} from "./mocks/MockWinterfellStarkVerifier.sol";
import {SafetyPlaneStub, SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @notice Modelo `IChatModel` minimalista de teste para comprovar que `chat()` nunca é chamado em rejeições.
contract PreregCountingChatModel is IChatModel {
    bytes32 private immutable _seed;
    bytes private _reply;

    constructor(bytes memory reply_, bytes32 seed_) {
        _reply = reply_;
        _seed = seed_;
    }

    function chat(bytes calldata prompt) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _reply, seed: _seed});
    }

    function replay(bytes calldata prompt, bytes32 seed_) external view override returns (Answer memory) {
        return Answer({read: prompt, reply: _reply, seed: seed_});
    }

    function card() external pure override returns (string memory) {
        return "prereg-counting-chat-model";
    }
}

/// @title ActionGatePqStarkPreregTest
/// @notice Teste de integração consumidor garantindo vinculação fail-closed de `preregManifestDigest`
///         no compromisso `proofPublicInputs` da rota `PROOF_SCHEME_PQ_STARK_HASH` em `ActionGate`.
contract ActionGatePqStarkPreregTest is Test {
    uint256 private constant SIGNER_PK = 0xB0B;
    uint256 private constant TEE_ATTESTOR_PK = 0x7EE2;

    bytes32 private constant GATE_VERSION = keccak256("agievm-pq-prereg-v1");
    bytes32 private constant POLICY_ID = keccak256("policy-pq-prereg-v1");
    bytes32 private constant MODEL_PQ = keccak256("model-pq-stark-prereg");
    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-pq-prereg-001");
    bytes private constant PROMPT = bytes("executar inferencia vinculada ao manifesto prereg");

    bytes32 private constant PQ_IMAGE_ID = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 private constant ENCLAVE_MEASUREMENT = keccak256("arkhe-wavs-sgx-enclave-prereg");
    bytes32 private constant ENCLAVE_SIGNER = keccak256("arkhe-wavs-sgx-signer-prereg");
    bytes32 private constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes private constant SAMPLE_DCAP_QUOTE = hex"03000200000000000102030405060708";
    uint256 private constant STARK_P = 0x0800000000000011000000000000000000000000000000000000000000000001;

    bytes32 private constant PREREG_MANIFEST_A = keccak256("prereg-manifest-digest-A");
    bytes32 private constant PREREG_MANIFEST_B = keccak256("prereg-manifest-digest-B");
    bytes32 private constant WORKLOAD_ID = keccak256("agievm-pq-prereg-workload-v1");

    ActionGate private gate;
    ModelRegistry private registry;
    ProofSchemeRouter private router;
    MockWinterfellStarkVerifier private winterfellExternal;
    PqStarkVerifierAdapter private pqAdapter;
    WavsSgxTeeVerifier private teeVerifier;
    PreregCountingChatModel private modelPq;

    address private signer;
    address private teeAttestor;
    bytes private canonicalPqEnvelope;

    function setUp() public {
        vm.warp(1_800_000_000);
        signer = vm.addr(SIGNER_PK);
        teeAttestor = vm.addr(TEE_ATTESTOR_PK);

        SafetyPlaneStub safetyPlane = new SafetyPlaneStub();
        ECDSAVerifier sigVerifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        modelPq = new PreregCountingChatModel(bytes("pq-prereg-reply"), keccak256("pq-prereg-seed"));
        registry.setModel(MODEL_PQ, address(modelPq));

        gate = new ActionGate(safetyPlane, sigVerifier, registry, GATE_VERSION, POLICY_ID);
        gate.setSeamS7(new SeamS7Stub());

        winterfellExternal = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, 127);
        pqAdapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(winterfellExternal));

        router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        teeVerifier = new WavsSgxTeeVerifier(address(this), 3600);
        MockDcapQuoteVerifier mockDcap = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
        teeVerifier.setDcapQuoteVerifier(address(mockDcap), true);
        teeVerifier.setPinnedMeasurement(ENCLAVE_MEASUREMENT, ENCLAVE_SIGNER, true);
        teeVerifier.setAuthorizedAttestor(teeAttestor, true);

        gate.setProofSchemeRouter(router);
        gate.setTeeAttestationVerifier(teeVerifier);

        registry.setProofSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ModelRegistry.ProofSchemeStatus.ACTIVE, 0, true
        );
        registry.bindModelProofScheme(MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        // Cabeçalho canônico Winterfell: 32 bytes image_id + 16 bytes final_state + corpo de prova.
        canonicalPqEnvelope =
            abi.encodePacked(PQ_IMAGE_ID, bytes16(0x0102030405060708090a0b0c0d0e0f10), bytes32(uint256(42)));
    }

    function _makeTeeAttestation(bytes32 messageHash, bytes32 proofDigest) internal view returns (bytes memory) {
        bytes32 reportDataDigest = teeVerifier.computeReportDataDigest(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, messageHash, proofDigest, WORKLOAD_ID
        );
        uint64 issuedAt = uint64(block.timestamp);
        bytes32 digest = teeVerifier.computeCoAttestationDigestV2(
            ENCLAVE_MEASUREMENT, ENCLAVE_SIGNER, reportDataDigest, issuedAt, TCB_UP_TO_DATE
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(TEE_ATTESTOR_PK, digest);
        bytes memory sig = abi.encodePacked(r, s, v);
        return abi.encode(
            ENCLAVE_MEASUREMENT, ENCLAVE_SIGNER, reportDataDigest, issuedAt, TCB_UP_TO_DATE, sig, SAMPLE_DCAP_QUOTE
        );
    }

    function _buildSignedPqRequest(uint256 nonce, bytes32 preregManifestDigest)
        internal
        view
        returns (ActionGate.ActionRequestV2 memory req, bytes32 messageHash)
    {
        req.proposalHash = PROPOSAL_HASH;
        req.modelId = MODEL_PQ;
        req.nonce = nonce;
        req.prompt = PROMPT;
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = gate.CAP_PROOF_ENVELOPE();
        req.proofSchemeId = ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH;
        req.workloadId = WORKLOAD_ID;
        req.proofEnvelope = canonicalPqEnvelope;
        req.preregManifestDigest = preregManifestDigest;

        messageHash = gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, messageHash);
        req.signature = abi.encodePacked(r, s, v);
    }

    /// @notice Teste consumidor principal: garante que a rota PQ-STARK vincula `preregManifestDigest`
    ///         ao compromisso `proofPublicInputs`, rejeita `bytes32(0)` ou divergente em modo fail-closed,
    ///         e nunca invoca `IChatModel.chat()` em rejeição.
    function testPqStarkCommitmentBindsPreregManifestDigest() public {
        gate.setExpectedPreregManifestDigest(PREREG_MANIFEST_A);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer)));

        // (0) Caminho legado de 4 argumentos (sem prereg) e digest zero revertem explicitamente com InvalidPreregManifestDigest.
        bytes32 sampleMsg = keccak256("sample-msg-prereg");
        vm.expectRevert(abi.encodeWithSelector(ActionGate.InvalidPreregManifestDigest.selector, bytes32(0), bytes32(0)));
        gate.computeExpectedProofPublicInputs(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, sampleMsg, MODEL_PQ, WORKLOAD_ID);

        vm.expectRevert(abi.encodeWithSelector(ActionGate.InvalidPreregManifestDigest.selector, bytes32(0), bytes32(0)));
        gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, sampleMsg, MODEL_PQ, WORKLOAD_ID, bytes32(0)
        );

        // (a) Prova PQ-STARK aceita quando preregManifestDigest coincide com o manifesto esperado.
        // Exatamente 1 chamada a IChatModel.chat() neste caso aceito + 0 chamadas nos 4 casos rejeitados abaixo.
        vm.expectCall(address(modelPq), abi.encodeWithSelector(IChatModel.chat.selector), 1);
        {
            (ActionGate.ActionRequestV2 memory okReq, bytes32 msgOk) = _buildSignedPqRequest(1, PREREG_MANIFEST_A);
            bytes32[] memory okInputs = gate.computeExpectedProofPublicInputs(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgOk, MODEL_PQ, WORKLOAD_ID, PREREG_MANIFEST_A
            );
            winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, okInputs);
            bytes32 proofDigest = keccak256(abi.encode(canonicalPqEnvelope, okInputs));
            okReq.proofPublicInputs = okInputs;
            okReq.teeAttestation = _makeTeeAttestation(msgOk, proofDigest);

            vm.expectEmit(false, true, true, true, address(gate));
            emit ActionGate.HighValueActionVerified(
                bytes32(0), MODEL_PQ, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, proofDigest, PREREG_MANIFEST_A
            );

            ActionGate.GateResult memory res = gate.executeRequestV2(okReq);
            assertTrue(res.approved, "prova PQ-STARK com preregManifestDigest coincidente deve aprovar");
            assertEq(res.reasonCode, ReasonCodes.APPROVED);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // (b1) Prova rejeitada em modo fail-closed quando preregManifestDigest == bytes32(0); chat() nao e chamado.
        {
            (ActionGate.ActionRequestV2 memory zeroReq, bytes32 msgZero) = _buildSignedPqRequest(2, bytes32(0));
            bytes32[] memory legacyInputs = new bytes32[](2);
            legacyInputs[0] = bytes32(uint256(msgZero) % STARK_P);
            legacyInputs[1] = bytes32(uint256(MODEL_PQ) % STARK_P);
            winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, legacyInputs);
            zeroReq.proofPublicInputs = legacyInputs;
            zeroReq.teeAttestation =
                _makeTeeAttestation(msgZero, keccak256(abi.encode(canonicalPqEnvelope, legacyInputs)));

            ActionGate.GateResult memory res = gate.executeRequestV2(zeroReq);
            assertFalse(res.approved, "preregManifestDigest == bytes32(0) deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // (b2) Prova rejeitada quando preregManifestDigest diverge do expectedPreregManifestDigest; chat() nao e chamado.
        {
            (ActionGate.ActionRequestV2 memory divReq, bytes32 msgDiv) = _buildSignedPqRequest(2, PREREG_MANIFEST_B);
            bytes32[] memory divInputs = gate.computeExpectedProofPublicInputs(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgDiv, MODEL_PQ, WORKLOAD_ID, PREREG_MANIFEST_B
            );
            winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, divInputs);
            divReq.proofPublicInputs = divInputs;
            divReq.teeAttestation = _makeTeeAttestation(msgDiv, keccak256(abi.encode(canonicalPqEnvelope, divInputs)));

            ActionGate.GateResult memory res = gate.executeRequestV2(divReq);
            assertFalse(res.approved, "preregManifestDigest divergente deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // (b3) Prova rejeitada quando proofPublicInputs derivam de preregManifestDigest divergente; chat() nao e chamado.
        {
            (ActionGate.ActionRequestV2 memory wrongInputsReq, bytes32 msgWrong) =
                _buildSignedPqRequest(2, PREREG_MANIFEST_A);
            bytes32[] memory mismatchedInputs = gate.computeExpectedProofPublicInputs(
                ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgWrong, MODEL_PQ, WORKLOAD_ID, PREREG_MANIFEST_B
            );
            winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, mismatchedInputs);
            wrongInputsReq.proofPublicInputs = mismatchedInputs;
            wrongInputsReq.teeAttestation =
                _makeTeeAttestation(msgWrong, keccak256(abi.encode(canonicalPqEnvelope, mismatchedInputs)));

            ActionGate.GateResult memory res = gate.executeRequestV2(wrongInputsReq);
            assertFalse(res.approved, "proofPublicInputs derivados de outro preregManifestDigest devem ser rejeitados");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 1);
        }

        // (b4) Prova rejeitada quando proofPublicInputs usam o compromisso legado (messageHash, modelId) sem prereg.
        {
            (ActionGate.ActionRequestV2 memory legacyPayloadReq, bytes32 msgLegacy) =
                _buildSignedPqRequest(2, PREREG_MANIFEST_A);
            bytes32[] memory legacyInputs = new bytes32[](2);
            legacyInputs[0] = bytes32(uint256(msgLegacy) % STARK_P);
            legacyInputs[1] = bytes32(uint256(MODEL_PQ) % STARK_P);
            winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, legacyInputs);
            legacyPayloadReq.proofPublicInputs = legacyInputs;
            legacyPayloadReq.teeAttestation =
                _makeTeeAttestation(msgLegacy, keccak256(abi.encode(canonicalPqEnvelope, legacyInputs)));

            ActionGate.GateResult memory res = gate.executeRequestV2(legacyPayloadReq);
            assertFalse(res.approved, "payload legado (messageHash, modelId) sem prereg deve ser rejeitado");
            assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_PROOF);
            assertEq(gate.lastNonce(signerKey), 1);
        }
    }

    /// @notice Garante isoladamente que nenhuma rejeição de `preregManifestDigest` invoca `IChatModel.chat()`.
    function testPqStarkRejectionNeverCallsChatModel() public {
        gate.setExpectedPreregManifestDigest(PREREG_MANIFEST_A);
        vm.expectCall(address(modelPq), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        (ActionGate.ActionRequestV2 memory zeroReq, bytes32 msgZero) = _buildSignedPqRequest(1, bytes32(0));
        bytes32[] memory legacyInputs = new bytes32[](2);
        legacyInputs[0] = bytes32(uint256(msgZero) % STARK_P);
        legacyInputs[1] = bytes32(uint256(MODEL_PQ) % STARK_P);
        winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, legacyInputs);
        zeroReq.proofPublicInputs = legacyInputs;
        zeroReq.teeAttestation = _makeTeeAttestation(msgZero, keccak256(abi.encode(canonicalPqEnvelope, legacyInputs)));

        ActionGate.GateResult memory resZero = gate.executeRequestV2(zeroReq);
        assertFalse(resZero.approved);
        assertEq(resZero.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        (ActionGate.ActionRequestV2 memory divReq, bytes32 msgDiv) = _buildSignedPqRequest(1, PREREG_MANIFEST_B);
        bytes32[] memory divInputs = gate.computeExpectedProofPublicInputs(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, msgDiv, MODEL_PQ, WORKLOAD_ID, PREREG_MANIFEST_B
        );
        winterfellExternal.registerCanonicalProof(canonicalPqEnvelope, divInputs);
        divReq.proofPublicInputs = divInputs;
        divReq.teeAttestation = _makeTeeAttestation(msgDiv, keccak256(abi.encode(canonicalPqEnvelope, divInputs)));

        ActionGate.GateResult memory resDiv = gate.executeRequestV2(divReq);
        assertFalse(resDiv.approved);
        assertEq(resDiv.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }
}
