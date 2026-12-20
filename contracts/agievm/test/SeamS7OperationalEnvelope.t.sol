// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployLocal} from "../script/DeployLocal.s.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {IChatModel} from "../src/IChatModel.sol";
import {ISeamS6} from "../src/ISeamS6.sol";
import {ISeamS7} from "../src/ISeamS7.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {ISeamS7OperationalEnvelope, SeamS7AuthorityVerifier} from "../src/SeamS7AuthorityVerifier.sol";

/// @title SeamS7OperationalEnvelopeTest
/// @notice Testes de integração Foundry consumidores para o `OperationalEnvelope` do `SeamS7AuthorityVerifier`
///         conectado ao `ActionGate` real via `DeployLocal`, validando aceitação dentro do envelope e
///         disparo automático fail-closed de `REVOKE`/`HOLD` fora do escopo provado.
contract SeamS7OperationalEnvelopeTest is Test {
    uint256 private constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    bytes private constant PROMPT = bytes("executar inferencia L8 sob OperationalEnvelope no Seam S7");

    bytes32 private constant HW_PROFILE_SGX_H100 = keccak256("ARKHE_HW_TEE_SGX_H100_V1");
    bytes32 private constant HW_PROFILE_UNTRUSTED = keccak256("ARKHE_HW_UNTRUSTED_HOST_V1");
    bytes32 private constant OTHER_MODEL_ID = keccak256("arkhe-model-rogue-v99");
    bytes32 private constant PREREG_REFUTATION_HASH = keccak256("ARKHE_PREREG_REFUTATION_PROTOCOL_L8_V1");
    uint64 private constant MAX_LATENCY_MS = 250;

    DeployLocal private deployLocal;
    ActionGate private gate;
    MockChatModel private mockModel;
    SeamS6AxiomaticCore private seamS6;
    SeamS7AuthorityVerifier private seamS7;

    address private governance;
    address private enforcer;
    address private attacker;
    bytes private signerPubkey;
    bytes32 private signerKey;
    bytes32 private modelId;

    function setUp() public {
        governance = vm.addr(ANVIL_DEFAULT_PK);
        enforcer = makeAddr("seam-s7-enforcer");
        attacker = makeAddr("untrusted-caller");
        signerPubkey = abi.encodePacked(governance);
        signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, signerPubkey));

        deployLocal = new DeployLocal();
        (,,, mockModel, gate,,) = deployLocal.run();
        seamS6 = SeamS6AxiomaticCore(address(gate.seamS6()));
        seamS7 = SeamS7AuthorityVerifier(address(gate.seamS7()));
        modelId = deployLocal.DEFAULT_MODEL_ID();

        vm.prank(governance);
        seamS7.setAuthorizedEnforcer(enforcer, true);
    }

    function _approveSeamS6(bytes32 proposalHash) internal {
        bytes32 constitutionalRoot = seamS6.constitutionalRoot();
        vm.prank(governance);
        seamS6.recordQuorumDecision(
            proposalHash,
            ISeamS6.Verdict.APPROVED,
            constitutionalRoot,
            keccak256(abi.encodePacked("quorum-s6-", proposalHash)),
            ReasonCodes.APPROVED
        );
    }

    function _signAction(bytes32 proposalHash, uint256 nonce)
        internal
        view
        returns (bytes32 msgHash, bytes memory sig)
    {
        msgHash = gate.computeMessageHash(
            proposalHash, modelId, nonce, PROMPT, gate.safetyPlane().currentPolicyEpoch().epochId
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ANVIL_DEFAULT_PK, msgHash);
        sig = abi.encodePacked(r, s, v);
    }

    function _defaultEnvelope() internal view returns (ISeamS7OperationalEnvelope.OperationalEnvelope memory) {
        return ISeamS7OperationalEnvelope.OperationalEnvelope({
            modelId: modelId,
            chainId: block.chainid,
            maxLatencyMs: MAX_LATENCY_MS,
            hardwareProfileHash: HW_PROFILE_SGX_H100
        });
    }

    function _registerL8TokenWithEnvelope(bytes32 proposalHash, bytes32 msgHash, bytes32 commitCertDigest)
        internal
        returns (bytes32 authorityDigest, bytes32 bindingKey, ISeamS7OperationalEnvelope.OperationalEnvelope memory env)
    {
        env = _defaultEnvelope();
        uint64 expiresAt = uint64(vm.getBlockTimestamp() + 1 hours);
        bindingKey = seamS7.computeBindingKey(proposalHash, modelId, msgHash, signerKey);

        vm.prank(governance);
        authorityDigest = seamS7.registerAuthorityTokenWithEnvelope(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash,
                signerKey: signerKey,
                tokenDigest: commitCertDigest,
                expiresAt: expiresAt,
                preregRefutationHash: PREREG_REFUTATION_HASH
            }),
            env
        );
    }

    /// @notice Cenário (a): token L8 apresentado dentro do `OperationalEnvelope` é aceito pelo
    ///         `SeamS7AuthorityVerifier` e aprova execução real no `ActionGate`.
    function test_token_within_operational_envelope_is_accepted_and_executes_action() public {
        bytes32 proposalHash = keccak256("proposal-envelope-ok");
        _approveSeamS6(proposalHash);

        (bytes32 msgHash, bytes memory sig) = _signAction(proposalHash, 1);
        (bytes32 authorityDigest, bytes32 bindingKey, ISeamS7OperationalEnvelope.OperationalEnvelope memory env) =
            _registerL8TokenWithEnvelope(proposalHash, msgHash, keccak256("commit-cert-l8-ok"));

        (ISeamS7OperationalEnvelope.OperationalEnvelope memory storedEnv, bytes32 storedDigest, bool bound) =
            seamS7.getOperationalEnvelope(bindingKey);
        assertTrue(bound, "envelope operacional deve estar vinculado");
        assertEq(storedDigest, seamS7.computeEnvelopeDigest(env), "digest do envelope deve coincidir");
        assertEq(storedEnv.modelId, modelId);
        assertEq(storedEnv.chainId, block.chainid);
        assertEq(storedEnv.maxLatencyMs, MAX_LATENCY_MS);
        assertEq(storedEnv.hardwareProfileHash, HW_PROFILE_SGX_H100);

        ISeamS7OperationalEnvelope.OperationalContext memory okCtx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId, chainId: block.chainid, observedLatencyMs: 120, hardwareProfileHash: HW_PROFILE_SGX_H100
        });

        (
            bool viewApproved,
            ISeamS7OperationalEnvelope.EnvelopeVerdict viewVerdict,
            bytes32 viewReason,
            bytes32 viewDigest
        ) = seamS7.verifySeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, okCtx);
        assertTrue(viewApproved, "verifySeamS7WithEnvelope deve aprovar dentro do envelope");
        assertEq(uint256(viewVerdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.APPROVED));
        assertEq(viewReason, ReasonCodes.APPROVED);
        assertEq(viewDigest, authorityDigest);

        vm.prank(enforcer);
        (
            bool enforcedApproved,
            ISeamS7OperationalEnvelope.EnvelopeVerdict enforcedVerdict,
            bytes32 enforcedReason,
            bytes32 enforcedDigest
        ) = seamS7.enforceSeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, okCtx);
        assertTrue(enforcedApproved, "enforceSeamS7WithEnvelope deve aprovar dentro do envelope");
        assertEq(uint256(enforcedVerdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.APPROVED));
        assertEq(enforcedReason, ReasonCodes.APPROVED);
        assertEq(enforcedDigest, authorityDigest);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(res.approved, "ActionGate deve aprovar token dentro do envelope");
        assertEq(res.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.receiptSeamS7Digest(res.receiptHash), authorityDigest);
    }

    /// @notice Cenário (b1): `modelId` divergente dispara `REVOKE` automático irreversível e
    ///         rejeita execução subsequente no `ActionGate` em `G_FAIL`.
    function test_model_mismatch_triggers_automatic_revoke_and_blocks_action_gate() public {
        bytes32 proposalHash = keccak256("proposal-envelope-model-mismatch");
        _approveSeamS6(proposalHash);

        (bytes32 msgHash, bytes memory sig) = _signAction(proposalHash, 1);
        (bytes32 authorityDigest, bytes32 bindingKey,) =
            _registerL8TokenWithEnvelope(proposalHash, msgHash, keccak256("commit-cert-l8-model-mismatch"));

        ISeamS7OperationalEnvelope.OperationalContext memory badModelCtx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: OTHER_MODEL_ID,
            chainId: block.chainid,
            observedLatencyMs: 80,
            hardwareProfileHash: HW_PROFILE_SGX_H100
        });

        vm.expectEmit(true, true, true, false, address(seamS7));
        emit ISeamS7OperationalEnvelope.OperationalEnvelopeAutoAction(
            bindingKey,
            proposalHash,
            ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE,
            seamS7.REASON_ENVELOPE_MODEL_MISMATCH(),
            bytes32(0),
            bytes32(0)
        );

        vm.prank(enforcer);
        (bool approved, ISeamS7OperationalEnvelope.EnvelopeVerdict verdict, bytes32 reasonCode, bytes32 seamDigest) =
            seamS7.enforceSeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, badModelCtx);

        assertFalse(approved, "modelo divergente deve falhar fechado");
        assertEq(uint256(verdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE));
        assertEq(reasonCode, seamS7.REASON_ENVELOPE_MODEL_MISMATCH());
        assertEq(seamDigest, bytes32(0));
        assertTrue(seamS7.revokedDigests(authorityDigest), "digest do token deve ser revogado permanentemente");

        // Mesmo reapresentando no ActionGate com o modelId original, o token permanece revogado em G_FAIL.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(res.approved, "ActionGate deve rejeitar token revogado por violacao de modelo");
        assertEq(res.reasonCode, seamS7.REASON_ENVELOPE_MODEL_MISMATCH());
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);
    }

    /// @notice Cenário (b2): `chainId` incorreto (no contexto observado e via mudança de cadeia `vm.chainId`)
    ///         dispara `REVOKE` automático e bloqueia fail-closed.
    function test_chain_id_mismatch_triggers_automatic_revoke_and_blocks_cross_chain_replay() public {
        bytes32 proposalHash = keccak256("proposal-envelope-chain-mismatch");
        _approveSeamS6(proposalHash);

        (bytes32 msgHash, bytes memory sig) = _signAction(proposalHash, 1);
        (bytes32 authorityDigest, bytes32 bindingKey,) =
            _registerL8TokenWithEnvelope(proposalHash, msgHash, keccak256("commit-cert-l8-chain-mismatch"));

        ISeamS7OperationalEnvelope.OperationalContext memory badChainCtx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId, chainId: 421614, observedLatencyMs: 90, hardwareProfileHash: HW_PROFILE_SGX_H100
        });

        vm.expectEmit(true, true, true, false, address(seamS7));
        emit ISeamS7OperationalEnvelope.OperationalEnvelopeAutoAction(
            bindingKey,
            proposalHash,
            ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE,
            seamS7.REASON_ENVELOPE_CHAIN_MISMATCH(),
            bytes32(0),
            bytes32(0)
        );

        vm.prank(enforcer);
        (bool approved, ISeamS7OperationalEnvelope.EnvelopeVerdict verdict, bytes32 reasonCode,) =
            seamS7.enforceSeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, badChainCtx);

        assertFalse(approved, "chainId divergente deve falhar fechado");
        assertEq(uint256(verdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE));
        assertEq(reasonCode, seamS7.REASON_ENVELOPE_CHAIN_MISMATCH());
        assertTrue(seamS7.revokedDigests(authorityDigest), "digest deve ser marcado como revogado");

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(res.approved, "ActionGate deve rejeitar token revogado por violacao de chainId");
        assertEq(res.reasonCode, seamS7.REASON_ENVELOPE_CHAIN_MISMATCH());
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);

        // Replay em outra cadeia (vm.chainId diferente) tambem falha fechado para um token novo valido.
        bytes32 proposalCross = keccak256("proposal-envelope-cross-chain");
        (bytes32 msgHashCross,) = _signAction(proposalCross, 2);
        _registerL8TokenWithEnvelope(proposalCross, msgHashCross, keccak256("commit-cert-l8-cross"));

        uint256 originalChainId = block.chainid;
        vm.chainId(originalChainId + 1);
        ISeamS7OperationalEnvelope.OperationalContext memory ctxAfterFork = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId, chainId: originalChainId, observedLatencyMs: 50, hardwareProfileHash: HW_PROFILE_SGX_H100
        });
        (bool crossApproved, ISeamS7OperationalEnvelope.EnvelopeVerdict crossVerdict,,) =
            seamS7.verifySeamS7WithEnvelope(proposalCross, modelId, msgHashCross, signerKey, ctxAfterFork);
        assertFalse(crossApproved, "replay cross-chain deve falhar fechado");
        assertEq(uint256(crossVerdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE));
    }

    /// @notice Cenário (b3): latência acima de `maxLatencyMs` dispara `HOLD` automático, bloqueia o
    ///         `ActionGate` em `G_FAIL` e só retoma após `releaseAuthorityHold` pela governança.
    function test_latency_breach_triggers_automatic_hold_and_recovers_only_via_governance() public {
        bytes32 proposalHash = keccak256("proposal-envelope-latency-hold");
        _approveSeamS6(proposalHash);

        (bytes32 msgHash, bytes memory sig) = _signAction(proposalHash, 1);
        (bytes32 authorityDigest, bytes32 bindingKey,) =
            _registerL8TokenWithEnvelope(proposalHash, msgHash, keccak256("commit-cert-l8-latency"));

        ISeamS7OperationalEnvelope.OperationalContext memory slowCtx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId,
            chainId: block.chainid,
            observedLatencyMs: MAX_LATENCY_MS + 1,
            hardwareProfileHash: HW_PROFILE_SGX_H100
        });

        vm.expectEmit(true, true, false, true, address(seamS7));
        emit ISeamS7OperationalEnvelope.AuthorityHoldUpdated(
            bindingKey, proposalHash, true, seamS7.REASON_ENVELOPE_LATENCY_EXCEEDED()
        );
        vm.expectEmit(true, true, true, false, address(seamS7));
        emit ISeamS7OperationalEnvelope.OperationalEnvelopeAutoAction(
            bindingKey,
            proposalHash,
            ISeamS7OperationalEnvelope.EnvelopeVerdict.HOLD,
            seamS7.REASON_ENVELOPE_LATENCY_EXCEEDED(),
            bytes32(0),
            bytes32(0)
        );

        vm.prank(enforcer);
        (bool approved, ISeamS7OperationalEnvelope.EnvelopeVerdict verdict, bytes32 reasonCode,) =
            seamS7.enforceSeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, slowCtx);

        assertFalse(approved, "latencia acima do teto deve falhar fechado em HOLD");
        assertEq(uint256(verdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.HOLD));
        assertEq(reasonCode, seamS7.REASON_ENVELOPE_LATENCY_EXCEEDED());
        assertFalse(seamS7.revokedDigests(authorityDigest), "HOLD por latencia nao revoga digest permanentemente");

        // Enquanto em HOLD, ActionGate deve rejeitar em G_FAIL sem chamar chat().
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);
        ActionGate.GateResult memory resHeld = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resHeld.approved, "ActionGate deve bloquear token em HOLD");
        assertEq(resHeld.reasonCode, seamS7.REASON_ENVELOPE_LATENCY_EXCEEDED());
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);

        // Chamador sem governanca nao pode liberar HOLD.
        vm.prank(attacker);
        vm.expectRevert(ISeamS7.Unauthorized.selector);
        seamS7.releaseAuthorityHold(proposalHash, modelId, msgHash, signerKey);

        // Governanca libera o HOLD apos remediacao; execucao no ActionGate passa a ser aprovada.
        vm.prank(governance);
        seamS7.releaseAuthorityHold(proposalHash, modelId, msgHash, signerKey);

        ActionGate.GateResult memory resRecovered = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(resRecovered.approved, "ActionGate deve aprovar apos liberacao de HOLD pela governanca");
        assertEq(resRecovered.reasonCode, ReasonCodes.APPROVED);
        assertEq(gate.receiptSeamS7Digest(resRecovered.receiptHash), authorityDigest);
    }

    /// @notice Cenário (b4): perfil de hardware incompatível dispara `REVOKE` automático irreversível
    ///         e `releaseAuthorityHold` não consegue reativar o token.
    function test_hardware_mismatch_triggers_irreversible_revoke() public {
        bytes32 proposalHash = keccak256("proposal-envelope-hw-mismatch");
        _approveSeamS6(proposalHash);

        (bytes32 msgHash, bytes memory sig) = _signAction(proposalHash, 1);
        (bytes32 authorityDigest, bytes32 bindingKey,) =
            _registerL8TokenWithEnvelope(proposalHash, msgHash, keccak256("commit-cert-l8-hw"));

        ISeamS7OperationalEnvelope.OperationalContext memory badHwCtx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId, chainId: block.chainid, observedLatencyMs: 60, hardwareProfileHash: HW_PROFILE_UNTRUSTED
        });

        vm.prank(enforcer);
        (bool approved, ISeamS7OperationalEnvelope.EnvelopeVerdict verdict, bytes32 reasonCode,) =
            seamS7.enforceSeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, badHwCtx);

        assertFalse(approved, "hardware incompativel deve falhar fechado");
        assertEq(uint256(verdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE));
        assertEq(reasonCode, seamS7.REASON_ENVELOPE_HARDWARE_MISMATCH());
        assertTrue(seamS7.revokedDigests(authorityDigest), "digest deve ser revogado permanentemente");

        // Tentativa de liberar HOLD em token revogado deve reverter com AuthorityAlreadyRevoked.
        vm.prank(governance);
        vm.expectRevert(abi.encodeWithSelector(ISeamS7.AuthorityAlreadyRevoked.selector, bindingKey));
        seamS7.releaseAuthorityHold(proposalHash, modelId, msgHash, signerKey);

        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector), 0);
        ActionGate.GateResult memory res = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(res.approved, "ActionGate deve bloquear token revogado por hardware incompativel");
        assertEq(res.reasonCode, seamS7.REASON_ENVELOPE_HARDWARE_MISMATCH());
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);
    }

    /// @notice Valida rejeição de envelopes inválidos no registro e proteção `onlyGovernanceOrEnforcer`.
    function test_invalid_envelope_reverts_and_unauthorized_enforcer_is_rejected() public {
        bytes32 proposalHash = keccak256("proposal-envelope-invalid");
        (bytes32 msgHash,) = _signAction(proposalHash, 1);
        uint64 expiresAt = uint64(vm.getBlockTimestamp() + 1 hours);

        // 1. maxLatencyMs == 0 deve reverter com InvalidOperationalEnvelope.
        ISeamS7OperationalEnvelope.OperationalEnvelope memory zeroLatencyEnv =
            ISeamS7OperationalEnvelope.OperationalEnvelope({
                modelId: modelId, chainId: block.chainid, maxLatencyMs: 0, hardwareProfileHash: HW_PROFILE_SGX_H100
            });
        vm.prank(governance);
        vm.expectRevert(ISeamS7OperationalEnvelope.InvalidOperationalEnvelope.selector);
        seamS7.registerAuthorityTokenWithEnvelope(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash,
                signerKey: signerKey,
                tokenDigest: keccak256("cert-invalid-1"),
                expiresAt: expiresAt,
                preregRefutationHash: PREREG_REFUTATION_HASH
            }),
            zeroLatencyEnv
        );

        // 2. hardwareProfileHash == bytes32(0) deve reverter com InvalidOperationalEnvelope.
        ISeamS7OperationalEnvelope.OperationalEnvelope memory zeroHwEnv = ISeamS7OperationalEnvelope.OperationalEnvelope({
            modelId: modelId, chainId: block.chainid, maxLatencyMs: MAX_LATENCY_MS, hardwareProfileHash: bytes32(0)
        });
        vm.prank(governance);
        vm.expectRevert(ISeamS7OperationalEnvelope.InvalidOperationalEnvelope.selector);
        seamS7.registerAuthorityTokenWithEnvelope(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash,
                signerKey: signerKey,
                tokenDigest: keccak256("cert-invalid-2"),
                expiresAt: expiresAt,
                preregRefutationHash: PREREG_REFUTATION_HASH
            }),
            zeroHwEnv
        );

        // 3. Chamador nao autorizado nao pode invocar enforceSeamS7WithEnvelope.
        _registerL8TokenWithEnvelope(proposalHash, msgHash, keccak256("cert-valid-enforcer-check"));
        ISeamS7OperationalEnvelope.OperationalContext memory ctx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId, chainId: block.chainid, observedLatencyMs: 50, hardwareProfileHash: HW_PROFILE_SGX_H100
        });
        vm.prank(attacker);
        vm.expectRevert(ISeamS7.Unauthorized.selector);
        seamS7.enforceSeamS7WithEnvelope(proposalHash, modelId, msgHash, signerKey, ctx);
    }
}
