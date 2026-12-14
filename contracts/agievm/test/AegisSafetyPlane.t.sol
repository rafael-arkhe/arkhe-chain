// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ActionGate} from "../src/ActionGate.sol";
import {AegisSafetyPlane} from "../src/AegisSafetyPlane.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface VmAegis {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function expectCall(address callee, bytes calldata data, uint64 count) external;
    function expectRevert(bytes4 selector) external;
    function prank(address msgSender) external;
    function warp(uint256 newTimestamp) external;
}

contract AegisSafetyPlaneTest {
    VmAegis private constant vm = VmAegis(address(uint160(uint256(keccak256("hevm cheat code")))));

    uint256 private constant SIGNER_PK = 0xA11CE;
    address private constant GUARDIAN = address(0x60A2D1A4);
    address private constant ATTACKER = address(0xBAD);

    bytes32 private constant GATE_VERSION = keccak256("agievm-stage3-v0.3.0");
    bytes32 private constant POLICY_ID = keccak256("policy-aegis-v1");
    bytes32 private constant POLICY_HASH_V1 = keccak256("aegis-policy-document-v1");
    bytes32 private constant POLICY_HASH_V2 = keccak256("aegis-policy-document-v2");
    bytes32 private constant MODEL_ID = keccak256("chatevm-stage3-v1");
    bytes32 private constant MODEL_ID_DISALLOWED = keccak256("chatevm-stage3-unlisted");
    bytes32 private constant PROPOSAL_HASH = keccak256("claim-prediction-001");
    bytes32 private constant PROPOSAL_HASH_2 = keccak256("claim-prediction-002");
    bytes private constant PROMPT = bytes("executar inferencia sob AegisSafetyPlane");
    bytes private constant DEFAULT_REPLY = bytes("resposta-stage3-aegis-ok");
    bytes32 private constant FIXED_SEED = keccak256("seed-stage3-aegis");

    AegisSafetyPlane private aegis;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    address private signer;

    function setUp() public {
        vm.warp(1_700_000_000);
        signer = vm.addr(SIGNER_PK);

        aegis = new AegisSafetyPlane(
            GUARDIAN,
            POLICY_HASH_V1,
            60, // janela de 60s
            3, // teto global: 3 ações/janela
            2, // teto por modelo: 2 ações/janela
            2, // nível máximo de risco permitido
            true, // exigir allowlist de modelo
            true // exigir alegação tipada registrada
        );
        verifier = new ECDSAVerifier();
        registry = new ModelRegistry();
        mockModel = new MockChatModel("mock-chatevm-stage3", DEFAULT_REPLY, keccak256("salt-s3"));
        mockModel.setFixedSeed(true, FIXED_SEED);

        registry.setModel(MODEL_ID, address(mockModel));
        registry.setModel(MODEL_ID_DISALLOWED, address(mockModel));

        aegis.setModelAllowed(MODEL_ID, true);
        aegis.registerClaim(
            PROPOSAL_HASH,
            AegisSafetyPlane.ClaimType.PREDICTION,
            AegisSafetyPlane.AegisPhase.APPLICATION,
            1,
            AegisSafetyPlane.ClaimStatus.ACTIVE,
            keccak256("formula-001"),
            keccak256("exp-001"),
            false,
            bytes32(0)
        );

        gate = new ActionGate(aegis, verifier, registry, GATE_VERSION, POLICY_ID);
        aegis.setAuthorizedGate(address(gate));
    }

    function _sign(bytes32 proposalHash, bytes32 modelId, uint256 nonce)
        internal
        returns (bytes memory sig)
    {
        bytes32 digest = gate.computeMessageHash(proposalHash, modelId, nonce, PROMPT);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SIGNER_PK, digest);
        sig = abi.encodePacked(r, s, v);
    }

    function test_immutable_policy_versions_append_only() public {
        assert(!aegis.IS_STAGE0_STUB());
        assert(aegis.latestPolicyVersion() == 1);
        assert(aegis.activePolicyVersion() == 1);

        AegisSafetyPlane.PolicyVersion memory v1Before = aegis.getPolicyVersion(1);
        assert(v1Before.policyHash == POLICY_HASH_V1);
        assert(v1Before.maxActionsPerWindow == 3);

        // Não-admin não pode publicar nova versão de política.
        vm.prank(GUARDIAN);
        vm.expectRevert(AegisSafetyPlane.Unauthorized.selector);
        aegis.publishPolicyVersion(POLICY_HASH_V2, 120, 10, 5, 3, true, false);

        // Admin publica v2; v1 permanece imutável.
        uint256 v2Id = aegis.publishPolicyVersion(POLICY_HASH_V2, 120, 10, 5, 3, true, false);
        assert(v2Id == 2);
        assert(aegis.latestPolicyVersion() == 2);
        assert(aegis.activePolicyVersion() == 2);

        AegisSafetyPlane.PolicyVersion memory v1After = aegis.getPolicyVersion(1);
        assert(v1After.policyHash == POLICY_HASH_V1);
        assert(v1After.windowSeconds == 60);
        assert(v1After.maxActionsPerWindow == 3);

        AegisSafetyPlane.PolicyVersion memory v2 = aegis.getPolicyVersion(2);
        assert(v2.policyHash == POLICY_HASH_V2);
        assert(v2.windowSeconds == 120);
        assert(v2.maxActionsPerWindow == 10);
    }

    function test_aegis_typed_claims_edges_and_principio_emergente_hygiene() public {
        bytes32 principioId = keccak256("principio-emergente-001");
        bytes32 emptyClaimId = keccak256("empty-matrix-cell-001");

        // PRINCIPIO_EMERGENTE exige riskLevel == 0 (whitepaper §25.4).
        vm.expectRevert(AegisSafetyPlane.InvalidClaim.selector);
        aegis.registerClaim(
            principioId,
            AegisSafetyPlane.ClaimType.PRINCIPIO_EMERGENTE,
            AegisSafetyPlane.AegisPhase.ONTOLOGY,
            1,
            AegisSafetyPlane.ClaimStatus.ACTIVE,
            bytes32(0),
            bytes32(0),
            false,
            bytes32(0)
        );

        aegis.registerClaim(
            principioId,
            AegisSafetyPlane.ClaimType.PRINCIPIO_EMERGENTE,
            AegisSafetyPlane.AegisPhase.ONTOLOGY,
            0,
            AegisSafetyPlane.ClaimStatus.ACTIVE,
            bytes32(0),
            bytes32(0),
            false,
            bytes32(0)
        );

        // PRINCIPIO_EMERGENTE não pode ser citado em aresta EVIDENCE.
        vm.expectRevert(AegisSafetyPlane.InvalidEdge.selector);
        aegis.appendTypedEdge(principioId, PROPOSAL_HASH, AegisSafetyPlane.EdgeKind.EVIDENCE);

        // Mas pode ter aresta INTERPRETATION.
        bytes32 edgeId =
            aegis.appendTypedEdge(principioId, PROPOSAL_HASH, AegisSafetyPlane.EdgeKind.INTERPRETATION);
        assert(aegis.edgeCount() == 1);
        assert(aegis.getEdge(edgeId).kind == AegisSafetyPlane.EdgeKind.INTERPRETATION);

        // PRINCIPIO_EMERGENTE nunca autoriza execução no ActionGate (zero chamadas a chat()).
        bytes memory sigPrincipio = _sign(principioId, MODEL_ID, 1);
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory resPrincipio = gate.executeAction(
            principioId,
            MODEL_ID,
            1,
            PROMPT,
            sigPrincipio,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!resPrincipio.approved);
        assert(resPrincipio.reasonCode == ReasonCodes.REJECTED_POLICY_VIOLATION);

        // Vacuidade explícita exige emptyReason != 0 e bloqueia execução (ainda zero chamadas a chat()).
        aegis.registerClaim(
            emptyClaimId,
            AegisSafetyPlane.ClaimType.PREDICTION,
            AegisSafetyPlane.AegisPhase.COLLECTION,
            1,
            AegisSafetyPlane.ClaimStatus.ACTIVE,
            bytes32(0),
            bytes32(0),
            true,
            keccak256("nao-medido-ainda")
        );

        bytes memory sigEmpty = _sign(emptyClaimId, MODEL_ID, 2);
        ActionGate.GateResult memory resEmpty = gate.executeAction(
            emptyClaimId,
            MODEL_ID,
            2,
            PROMPT,
            sigEmpty,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!resEmpty.approved);
        assert(resEmpty.reasonCode == ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    function test_model_allowlist_blocks_disallowed_model_before_verifier() public {
        bytes memory sig = _sign(PROPOSAL_HASH, MODEL_ID_DISALLOWED, 1);

        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_HASH,
            MODEL_ID_DISALLOWED,
            1,
            PROMPT,
            sig,
            abi.encodePacked(signer),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!res.approved);
        assert(res.reasonCode == ReasonCodes.REJECTED_MODEL_NOT_ALLOWED);
    }

    function test_rate_caps_enforce_and_reset_on_next_window() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Ação 1 e 2 no MODEL_ID aprovam (teto por modelo = 2).
        ActionGate.GateResult memory r1 = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, _sign(PROPOSAL_HASH, MODEL_ID, 1), pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(r1.approved);

        ActionGate.GateResult memory r2 = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, _sign(PROPOSAL_HASH, MODEL_ID, 2), pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(r2.approved);

        // Ação 3 no mesmo MODEL_ID na mesma janela deve ser bloqueada por REJECTED_RATE_LIMIT.
        // Entre r3 (rejeitada) e r4 (aprovada após warp), verifier e chat() são chamados exatamente 1 vez.
        bytes memory sig3 = _sign(PROPOSAL_HASH, MODEL_ID, 3);
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 1);

        ActionGate.GateResult memory r3 = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 3, PROMPT, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!r3.approved);
        assert(r3.reasonCode == ReasonCodes.REJECTED_RATE_LIMIT);

        // Avança para a próxima janela de 60s -> orçamento é restaurado.
        vm.warp(1_700_000_060);
        ActionGate.GateResult memory r4 = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 3, PROMPT, sig3, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(r4.approved);
    }

    function test_guardian_emergency_pause_and_veto_block_before_verifier_and_chat() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig = _sign(PROPOSAL_HASH, MODEL_ID, 1);

        // Atacante não pode pausar.
        vm.prank(ATTACKER);
        vm.expectRevert(AegisSafetyPlane.Unauthorized.selector);
        aegis.pause();

        // Guardião aciona pausa de emergência.
        vm.prank(GUARDIAN);
        aegis.pause();
        assert(aegis.paused());

        // M1: nem verificador nem chat() podem ser chamados enquanto pausado.
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 0);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);

        ActionGate.GateResult memory pausedRes = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!pausedRes.approved);
        assert(pausedRes.reasonCode == ReasonCodes.REJECTED_GUARDIAN_PAUSED);

        // Guardião não pode despausar (separação de poderes).
        vm.prank(GUARDIAN);
        vm.expectRevert(AegisSafetyPlane.Unauthorized.selector);
        aegis.unpause();

        // Admin despausa, mas guardião veta a proposta específica (ainda zero chamadas a verifier e chat()).
        aegis.unpause();
        vm.prank(GUARDIAN);
        aegis.setProposalVeto(PROPOSAL_HASH, true);

        ActionGate.GateResult memory vetoRes = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!vetoRes.approved);
        assert(vetoRes.reasonCode == ReasonCodes.REJECTED_SAFETY_PLANE);
    }

    function test_unauthorized_caller_cannot_drain_rate_budget_via_evaluate_action() public {
        vm.prank(ATTACKER);
        vm.expectRevert(AegisSafetyPlane.Unauthorized.selector);
        aegis.evaluateAction(PROPOSAL_HASH, MODEL_ID, bytes32(uint256(1)));

        // Proposta não registrada também falha na política quando requireRegisteredClaim == true.
        (bool allowed, bytes32 reason) = aegis.isActionAllowed(PROPOSAL_HASH_2, MODEL_ID);
        assert(!allowed);
        assert(reason == ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    function test_heartbeat_ttl_fail_closed_and_recovery() public {
        address relayer = address(0xBEEF);
        bytes memory pubkey = abi.encodePacked(signer);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        bytes memory sig1 = _sign(PROPOSAL_HASH, MODEL_ID, 1);

        // 1. Habilita enforcement sem heartbeat -> REJECTED_INDETERMINATE sem chat() nem avanço de nonce.
        // Ao longo de todo o teste (4 chamadas a executeAction: 2 rejeitadas, 2 aprovadas),
        // verifier e chat() devem ser invocados exatamente 2 vezes (0 nas rejeições por heartbeat).
        vm.expectCall(address(verifier), abi.encodeWithSelector(ECDSAVerifier.verify.selector), 2);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 2);

        aegis.setHeartbeatRelayer(relayer);
        aegis.setHeartbeatConfig(true, 90);

        (bool allowedMissing, bytes32 reasonMissing) = aegis.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedMissing);
        assert(reasonMissing == ReasonCodes.REJECTED_INDETERMINATE);

        ActionGate.GateResult memory resMissing = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!resMissing.approved);
        assert(resMissing.reasonCode == ReasonCodes.REJECTED_INDETERMINATE);
        assert(gate.lastNonce(signerKey) == 0);

        // 2. Relayer não autorizado é rejeitado.
        vm.prank(ATTACKER);
        vm.expectRevert(AegisSafetyPlane.Unauthorized.selector);
        aegis.recordHeartbeat(50, uint64(block.timestamp), keccak256("aegis-juno-50"));

        // 3. Relayer autorizado publica heartbeat -> ação aprova.
        vm.prank(relayer);
        aegis.recordHeartbeat(50, uint64(block.timestamp), keccak256("aegis-juno-50"));
        assert(aegis.isHeartbeatFresh());

        ActionGate.GateResult memory resOk = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 1, PROMPT, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(resOk.approved);
        assert(resOk.reasonCode == ReasonCodes.APPROVED);
        assert(gate.lastNonce(signerKey) == 1);

        // 4. Zero-TTL falha fechado com REJECTED_INDETERMINATE.
        aegis.setHeartbeatConfig(true, 0);
        bytes memory sig2 = _sign(PROPOSAL_HASH, MODEL_ID, 2);
        ActionGate.GateResult memory resZeroTtl = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, sig2, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!resZeroTtl.approved);
        assert(resZeroTtl.reasonCode == ReasonCodes.REJECTED_INDETERMINATE);
        assert(gate.lastNonce(signerKey) == 1);

        // 5. Heartbeat expirado -> REJECTED_INDETERMINATE, mas pausa do guardião tem precedência.
        aegis.setHeartbeatConfig(true, 90);
        uint64 warpedTs = 1_700_000_000 + 91;
        vm.warp(warpedTs);
        (bool allowedStale, bytes32 reasonStale) = aegis.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedStale);
        assert(reasonStale == ReasonCodes.REJECTED_INDETERMINATE);

        vm.prank(GUARDIAN);
        aegis.pause();
        (bool allowedPaused, bytes32 reasonPaused) = aegis.isActionAllowed(PROPOSAL_HASH, MODEL_ID);
        assert(!allowedPaused);
        assert(reasonPaused == ReasonCodes.REJECTED_GUARDIAN_PAUSED);

        // 6. Despausa e posta novo heartbeat -> execução retomada.
        aegis.unpause();
        vm.prank(relayer);
        aegis.recordHeartbeat(55, warpedTs, keccak256("aegis-juno-55"));
        ActionGate.GateResult memory resRecovered = gate.executeAction(
            PROPOSAL_HASH, MODEL_ID, 2, PROMPT, sig2, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(resRecovered.approved);
        assert(resRecovered.reasonCode == ReasonCodes.APPROVED);
        assert(gate.lastNonce(signerKey) == 2);
    }
}
