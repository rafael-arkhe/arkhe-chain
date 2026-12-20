// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployLocal} from "../script/DeployLocal.s.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {IGuardianHierarchy} from "../src/IGuardianHierarchy.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {ISeamS6} from "../src/ISeamS6.sol";
import {ISeamS7} from "../src/ISeamS7.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {SeamS7AuthorityVerifier} from "../src/SeamS7AuthorityVerifier.sol";
import {WormGraphCheckpointAnchor} from "../src/WormGraphCheckpointAnchor.sol";
import {WormGraphReceiptAnchor} from "../src/WormGraphReceiptAnchor.sol";

/// @title DeployLocalSeamTest
/// @notice Teste de costura (seam) do consumidor `script/DeployLocal.s.sol`.
/// @dev Exercita `DeployLocal.run()` de ponta a ponta validando a fiação do `ISafetyPlane`,
///      a titularidade do deployer/guardião padrão do Anvil, a aprovação nominal no `ActionGate`
///      e a superfície v1.5 de veto assinado (`vetoHash`).
contract DeployLocalSeamTest is Test {
    // Mesma chave padrão da conta #0 do Anvil usada pelo script DeployLocal.s.sol.
    uint256 private constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    uint256 private constant NON_GUARDIAN_PK = 0xBAD0;

    bytes32 private constant SIGNER_KEY = keccak256("deploy-local-seam-signer");
    bytes32 private constant UNALLOWED_MODEL_ID = keccak256("unallowed-local-model-v0");
    bytes32 private constant PROPOSAL_OK = keccak256("deploy-local-seam-proposal-ok");
    bytes32 private constant PROPOSAL_VETOED = keccak256("deploy-local-seam-proposal-vetoed");
    bytes private constant PROMPT = bytes("verificar costura DeployLocal AGIEVM");

    address private anvilDeployer;
    bytes private anvilPubkey;
    address private nonGuardian;

    DeployLocal private deployLocal;
    ISafetyPlane private safetyPlane;
    ECDSAVerifier private verifier;
    ModelRegistry private registry;
    MockChatModel private mockModel;
    ActionGate private gate;
    WormGraphReceiptAnchor private receiptAnchor;
    WormGraphCheckpointAnchor private checkpointAnchor;

    function setUp() public {
        vm.warp(1_700_000_000);
        anvilDeployer = vm.addr(ANVIL_DEFAULT_PK);
        anvilPubkey = abi.encodePacked(anvilDeployer);
        nonGuardian = vm.addr(NON_GUARDIAN_PK);

        deployLocal = new DeployLocal();
        (safetyPlane, verifier, registry, mockModel, gate, receiptAnchor, checkpointAnchor) = deployLocal.run();
    }

    function _signAction(bytes32 proposalHash, bytes32 modelId, uint256 nonce) internal view returns (bytes memory) {
        bytes32 digest = gate.computeMessageHash(
            proposalHash, modelId, nonce, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ANVIL_DEFAULT_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    function _expectedVetoHash(bytes32 proposalHash, bytes32 reasonCode) internal view returns (bytes32) {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(abi.encode("SAFETY_VETO", block.chainid, address(safetyPlane), proposalHash, effectiveReason));
    }

    function _signVetoDigest(uint256 pk, bytes32 proposalHash, bytes32 reasonCode)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _expectedVetoHash(proposalHash, reasonCode);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @notice Verifica a fiação completa dos contratos implantados por `DeployLocal.run()`.
    function test_deploy_local_wires_isafety_plane_and_core_contracts() public view {
        assertTrue(address(safetyPlane) != address(0), "ISafetyPlane deve ser implantado");
        assertEq(
            address(gate.safetyPlane()), address(safetyPlane), "ActionGate deve apontar para o ISafetyPlane implantado"
        );
        assertEq(
            address(gate.signatureVerifier()),
            address(verifier),
            "ActionGate deve apontar para o ECDSAVerifier implantado"
        );
        assertEq(
            address(gate.modelRegistry()), address(registry), "ActionGate deve apontar para o ModelRegistry implantado"
        );
        assertEq(
            address(gate.receiptAnchor()), address(receiptAnchor), "ActionGate deve vincular WormGraphReceiptAnchor"
        );
        assertEq(gate.deployer(), anvilDeployer, "deployer do ActionGate deve ser a conta #0 do Anvil");
        assertEq(
            registry.resolve(deployLocal.DEFAULT_MODEL_ID()),
            address(mockModel),
            "DEFAULT_MODEL_ID deve resolver para MockChatModel"
        );
        assertEq(
            receiptAnchor.actionGate(),
            address(gate),
            "WormGraphReceiptAnchor deve autorizar apenas o ActionGate implantado"
        );
        assertEq(
            checkpointAnchor.owner(), anvilDeployer, "owner do WormGraphCheckpointAnchor deve ser a conta #0 do Anvil"
        );
        assertTrue(
            checkpointAnchor.authorizedSubmitters(anvilDeployer),
            "conta #0 do Anvil deve estar autorizada no WormGraphCheckpointAnchor"
        );

        // Confirma que DeployLocal implantou o SafetyPlane real (não stub) devidamente configurado.
        SafetyPlane realPlane = SafetyPlane(address(safetyPlane));
        assertFalse(realPlane.IS_STAGE0_STUB(), "DeployLocal deve implantar SafetyPlane real");
        assertEq(realPlane.admin(), anvilDeployer, "admin do SafetyPlane deve ser a conta #0 do Anvil");
        assertTrue(realPlane.isWarden(anvilDeployer), "conta #0 do Anvil deve ser Warden ativo no SafetyPlane");
        assertEq(realPlane.authorizedGate(), address(gate), "SafetyPlane deve autorizar o ActionGate implantado");
        assertEq(
            address(realPlane.signatureVerifier()),
            address(verifier),
            "SafetyPlane deve vincular o ECDSAVerifier implantado"
        );
        assertEq(
            realPlane.activePolicyId(),
            deployLocal.DEFAULT_POLICY_ID(),
            "politica ativa do SafetyPlane deve corresponder a DEFAULT_POLICY_ID"
        );
        assertEq(realPlane.activePolicyVersion(), 1, "versao ativa inicial da politica deve ser 1");
        assertTrue(
            realPlane.allowedModels(deployLocal.DEFAULT_MODEL_ID()),
            "DEFAULT_MODEL_ID deve estar na allowlist do SafetyPlane"
        );
        assertTrue(
            address(realPlane.policyRegistry()) != address(0),
            "SafetyPlane deve apontar para um AegisPolicyRegistry valido"
        );
        // Confirma fiação ativa de SeamS6AxiomaticCore e SeamS7AuthorityVerifier no ActionGate.
        assertTrue(address(gate.seamS6()) != address(0), "DeployLocal deve implantar e configurar SeamS6");
        assertTrue(gate.seamS6Required(), "DeployLocal deve ativar seamS6Required");
        SeamS6AxiomaticCore seamS6 = SeamS6AxiomaticCore(address(gate.seamS6()));
        assertEq(
            gate.expectedConstitutionalRoot(),
            seamS6.CANONICAL_CONSTITUTIONAL_ROOT(),
            "DeployLocal deve ancorar a raiz constitucional canonica"
        );
        assertEq(seamS6.governance(), anvilDeployer, "governanca do SeamS6 deve ser a conta #0 do Anvil");

        assertTrue(address(gate.seamS7()) != address(0), "DeployLocal deve implantar e configurar SeamS7");
        SeamS7AuthorityVerifier seamS7 = SeamS7AuthorityVerifier(address(gate.seamS7()));
        assertEq(seamS7.governance(), anvilDeployer, "governanca do SeamS7 deve ser a conta #0 do Anvil");
    }

    /// @notice Verifica que o `SafetyPlane` real impõe allowlist fail-closed e controles de guardião.
    function test_deploy_local_real_safety_plane_enforces_allowlist_and_guardian_controls() public {
        SafetyPlane realPlane = SafetyPlane(address(safetyPlane));
        bytes32 modelId = deployLocal.DEFAULT_MODEL_ID();

        // Modelo fora da allowlist deve falhar fechado com REJECTED_MODEL_NOT_ALLOWED.
        (bool allowedUnknown, bytes32 reasonUnknown) = safetyPlane.isActionAllowed(PROPOSAL_OK, UNALLOWED_MODEL_ID);
        assertFalse(allowedUnknown, "modelo fora da allowlist deve ser bloqueado");
        assertEq(
            reasonUnknown,
            ReasonCodes.REJECTED_MODEL_NOT_ALLOWED,
            "modelo nao autorizado deve retornar REJECTED_MODEL_NOT_ALLOWED"
        );

        // Não guardião não pode acionar disjuntor.
        vm.prank(nonGuardian);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        realPlane.tripCircuitBreaker();

        // Warden pode acionar disjuntor imediatamente (fail-closed) e desarmar apenas com quórum 2-de-3.
        address[3] memory wardens = realPlane.getWardenTriumvirate();
        vm.prank(anvilDeployer);
        realPlane.tripCircuitBreaker();
        (bool allowedTripped, bytes32 reasonTripped) = safetyPlane.isActionAllowed(PROPOSAL_OK, modelId);
        assertFalse(allowedTripped, "disjuntor acionado deve bloquear acoes");
        assertEq(
            reasonTripped,
            ReasonCodes.REJECTED_CIRCUIT_BREAKER,
            "disjuntor acionado deve retornar REJECTED_CIRCUIT_BREAKER"
        );

        bytes32 disarmHash = realPlane.computeRecoveryActionHash(
            realPlane.RECOVERY_DISARM_CIRCUIT_BREAKER(), bytes32(0), realPlane.recoveryNonce()
        );
        vm.prank(wardens[0]);
        realPlane.approveRecoveryAction(disarmHash);
        vm.prank(wardens[1]);
        realPlane.approveRecoveryAction(disarmHash);
        bytes32 envelopeDigest = keccak256("deploy-local-healthy-envelope");
        bytes32 evidenceDigest = keccak256("deploy-local-recovery-evidence");
        uint64 measuredAt = uint64(block.timestamp);
        bytes32 proofDigest = realPlane.computeRecoveryProofDigest(envelopeDigest, evidenceDigest, measuredAt);
        (uint8 pv, bytes32 pr, bytes32 ps) = vm.sign(ANVIL_DEFAULT_PK, proofDigest);
        IGuardianHierarchy.EnvelopeRecoveryProof memory proof = IGuardianHierarchy.EnvelopeRecoveryProof({
            envelopeDigest: envelopeDigest,
            recoveryEvidenceDigest: evidenceDigest,
            measuredAt: measuredAt,
            signature: abi.encodePacked(pr, ps, pv),
            pubkey: anvilPubkey,
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
        vm.prank(wardens[1]);
        realPlane.disarmCircuitBreaker(proof);
        (bool allowedRestored, bytes32 reasonRestored) = safetyPlane.isActionAllowed(PROPOSAL_OK, modelId);
        assertTrue(allowedRestored, "desarme do disjuntor deve restaurar aprovacao");
        assertEq(reasonRestored, ReasonCodes.APPROVED, "desarme do disjuntor deve retornar APPROVED");

        // Warden pode pausar imediatamente e retomar o modelo padrão sob quórum 2-de-3.
        vm.prank(anvilDeployer);
        realPlane.pauseModel(modelId);
        (bool allowedPaused, bytes32 reasonPaused) = safetyPlane.isActionAllowed(PROPOSAL_OK, modelId);
        assertFalse(allowedPaused, "modelo pausado deve ser bloqueado");
        assertEq(reasonPaused, ReasonCodes.REJECTED_SAFETY_PLANE, "modelo pausado deve retornar REJECTED_SAFETY_PLANE");

        bytes32 unpauseHash =
            realPlane.computeRecoveryActionHash(realPlane.RECOVERY_UNPAUSE_MODEL(), modelId, realPlane.recoveryNonce());
        vm.prank(wardens[0]);
        realPlane.approveRecoveryAction(unpauseHash);
        vm.prank(wardens[1]);
        realPlane.approveRecoveryAction(unpauseHash);
        vm.prank(wardens[1]);
        realPlane.unpauseModel(modelId, proof);
        (bool allowedUnpaused, bytes32 reasonUnpaused) = safetyPlane.isActionAllowed(PROPOSAL_OK, modelId);
        assertTrue(allowedUnpaused, "retomada do modelo deve restaurar aprovacao");
        assertEq(reasonUnpaused, ReasonCodes.APPROVED, "retomada do modelo deve retornar APPROVED");
    }

    /// @notice Verifica que o `ISafetyPlane` implantado permite o modelo padrão e aprova ações no `ActionGate`.
    function test_deploy_local_isafety_plane_allows_default_model_and_executes_action() public {
        bytes32 modelId = deployLocal.DEFAULT_MODEL_ID();

        (bool allowedView, bytes32 reasonView) = safetyPlane.isActionAllowed(PROPOSAL_OK, modelId);
        assertTrue(allowedView, "isActionAllowed deve aprovar o modelo padrao apos DeployLocal");
        assertEq(reasonView, ReasonCodes.APPROVED, "motivo inicial deve ser APPROVED");

        (bool allowedEval, bytes32 reasonEval) = safetyPlane.evaluateAction(PROPOSAL_OK, modelId, SIGNER_KEY);
        assertTrue(allowedEval, "evaluateAction deve aprovar o modelo padrao apos DeployLocal");
        assertEq(reasonEval, ReasonCodes.APPROVED, "evaluateAction deve retornar APPROVED");

        SeamS6AxiomaticCore seamS6 = SeamS6AxiomaticCore(address(gate.seamS6()));
        SeamS7AuthorityVerifier seamS7 = SeamS7AuthorityVerifier(address(gate.seamS7()));

        bytes32 constitutionalRoot = seamS6.constitutionalRoot();
        vm.prank(anvilDeployer);
        seamS6.recordQuorumDecision(
            PROPOSAL_OK,
            ISeamS6.Verdict.APPROVED,
            constitutionalRoot,
            keccak256("quorum-deploy-local-ok"),
            ReasonCodes.APPROVED
        );

        bytes memory sig = _signAction(PROPOSAL_OK, modelId, 1);
        // Sem registro do AuthorityToken L9, o Seam S7 real falha fechado em G_FAIL (nunca REJECTED_SEAM_S7_MISSING).
        // Ao final do teste (rejeição + aprovação), chat() deve ser invocado exatamente 1 vez.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory resUnreg = gate.executeAction(
            PROPOSAL_OK,
            modelId,
            1,
            PROMPT,
            sig,
            anvilPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resUnreg.approved, "sem AuthorityToken L9 o ActionGate deve rejeitar em fail-closed");
        assertEq(
            resUnreg.reasonCode,
            ReasonCodes.REJECTED_SEAM_S7_FAILED,
            "DeployLocal nao pode retornar REJECTED_SEAM_S7_MISSING"
        );
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL, "estado terminal deve ser G_FAIL sem S7");

        bytes32 messageHash =
            gate.computeMessageHash(PROPOSAL_OK, modelId, 1, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId);
        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, anvilPubkey));
        vm.prank(anvilDeployer);
        bytes32 authorityDigest = seamS7.registerAuthorityToken(
            ISeamS7.AuthorityGrant({
                proposalHash: PROPOSAL_OK,
                modelId: modelId,
                messageHash: messageHash,
                signerKey: signerKey,
                tokenDigest: keccak256("commit-cert-deploy-local-1"),
                expiresAt: uint64(block.timestamp + 1 hours),
                preregRefutationHash: keccak256("prereg-refutation-deploy-local-1")
            })
        );

        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_OK,
            modelId,
            1,
            PROMPT,
            sig,
            anvilPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertTrue(res.approved, "ActionGate deve aprovar acao assinada apos DeployLocal");
        assertEq(res.reasonCode, ReasonCodes.APPROVED, "ActionGate deve retornar APPROVED");
        assertTrue(res.receiptHash != bytes32(0), "receiptHash deve ser ancorado");
        assertEq(
            gate.receiptSeamS7Digest(res.receiptHash),
            authorityDigest,
            "digest S7 ancorado no recibo deve coincidir com o AuthorityToken L9"
        );
        assertEq(receiptAnchor.sequence(), 1, "sequencia do WormGraphReceiptAnchor deve avancar");
        assertEq(
            receiptAnchor.latestReceiptHash(),
            res.receiptHash,
            "ultimo recibo ancorado deve corresponder ao retorno do ActionGate"
        );
    }

    /// @notice Verifica que o deployer/guardião padrão pode registrar veto assinado v1.5 bloqueando o `ActionGate`.
    function test_deploy_local_isafety_plane_signed_veto_blocks_action_gate() public {
        bytes32 modelId = deployLocal.DEFAULT_MODEL_ID();
        bytes memory vetoSig = _signVetoDigest(ANVIL_DEFAULT_PK, PROPOSAL_VETOED, bytes32(0));
        bytes32 expectedHash = _expectedVetoHash(PROPOSAL_VETOED, bytes32(0));

        // Chamador não autorizado não pode registrar veto em nome da conta #0 do Anvil.
        vm.prank(nonGuardian);
        vm.expectRevert(SafetyPlane.Unauthorized.selector);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_VETOED, bytes32(0), vetoSig, abi.encodePacked(nonGuardian), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // SafetyPlane real valida a assinatura criptográfica via ECDSAVerifier (rejeita assinatura forjada).
        bytes memory forgedSig = _signVetoDigest(NON_GUARDIAN_PK, PROPOSAL_VETOED, bytes32(0));
        vm.prank(anvilDeployer);
        vm.expectRevert(SafetyPlane.InvalidVetoSignature.selector);
        safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_VETOED, bytes32(0), forgedSig, anvilPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Guardião/deployer padrão grava veto assinado irreversível via ISafetyPlane.
        vm.prank(anvilDeployer);
        bytes32 vetoHash = safetyPlane.recordSignedSafetyVeto(
            PROPOSAL_VETOED, bytes32(0), vetoSig, anvilPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertEq(vetoHash, expectedHash, "vetoHash deve corresponder ao digest canonico");

        ISafetyPlane.SignedSafetyVeto memory stored = safetyPlane.getSignedSafetyVeto(PROPOSAL_VETOED);
        assertTrue(stored.active, "veto gravado deve estar ativo");
        assertEq(stored.vetoHash, expectedHash, "stored.vetoHash divergente");
        assertEq(stored.guardian, anvilDeployer, "guardian deve ser a conta #0 do Anvil");
        assertEq(stored.reasonCode, ReasonCodes.SAFETY_VETO, "reasonCode deve ser SAFETY_VETO");

        // Irreversibilidade no SafetyPlane real: releaseProposalHold deve reverter com SignedVetoIrreversible.
        IGuardianHierarchy.EnvelopeRecoveryProof memory dummyProof;
        vm.prank(anvilDeployer);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, PROPOSAL_VETOED));
        SafetyPlane(address(safetyPlane)).releaseProposalHold(PROPOSAL_VETOED, dummyProof);

        // Aprova o Seam S6 para a proposta vetada a fim de exercitar o bloqueio pelo SAFETY_VETO no SafetyPlane.
        SeamS6AxiomaticCore seamS6 = SeamS6AxiomaticCore(address(gate.seamS6()));
        bytes32 canonicalRoot = seamS6.CANONICAL_CONSTITUTIONAL_ROOT();
        vm.prank(anvilDeployer);
        seamS6.recordQuorumDecision(
            PROPOSAL_VETOED,
            ISeamS6.Verdict.APPROVED,
            canonicalRoot,
            keccak256("deploy-local-quorum-vetoed"),
            ReasonCodes.APPROVED
        );

        // ActionGate deve rejeitar com SAFETY_VETO sem chamar IChatModel.chat().
        bytes memory actionSig = _signAction(PROPOSAL_VETOED, modelId, 1);
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            PROPOSAL_VETOED,
            modelId,
            1,
            PROMPT,
            actionSig,
            anvilPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );

        assertFalse(res.approved, "ActionGate deve bloquear proposta com veto assinado");
        assertEq(res.reasonCode, ReasonCodes.SAFETY_VETO, "ActionGate deve retornar SAFETY_VETO");
        assertEq(receiptAnchor.sequence(), 0, "acao bloqueada nao deve ancorar recibo");
    }
}
