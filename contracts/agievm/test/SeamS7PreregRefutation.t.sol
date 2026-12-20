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

/// @title SeamS7PreregRefutationTest
/// @notice Testes consumidores/integração Foundry validando a obrigatoriedade fail-closed de
///         `preregRefutationHash != bytes32(0)` em `ISeamS7` / `SeamS7AuthorityVerifier` e sua
///         ancoragem no `seamDigest` do recibo do `ActionGate`.
contract SeamS7PreregRefutationTest is Test {
    uint256 private constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;
    bytes private constant PROMPT = bytes("executar acao L8/L9 com preregRefutationHash obrigatorio");

    bytes32 private constant HW_PROFILE_SGX_H100 = keccak256("ARKHE_HW_TEE_SGX_H100_V1");
    bytes32 private constant PREREG_REFUTATION_HASH_A = keccak256("ARKHE_PREREG_REFUTATION_PROTOCOL_ALPHA_V1");
    bytes32 private constant PREREG_REFUTATION_HASH_B = keccak256("ARKHE_PREREG_REFUTATION_PROTOCOL_BETA_V1");
    uint64 private constant MAX_LATENCY_MS = 250;

    DeployLocal private deployLocal;
    ActionGate private gate;
    MockChatModel private mockModel;
    SeamS6AxiomaticCore private seamS6;
    SeamS7AuthorityVerifier private seamS7;

    address private governance;
    bytes private signerPubkey;
    bytes32 private signerKey;
    bytes32 private modelId;

    function setUp() public {
        governance = vm.addr(ANVIL_DEFAULT_PK);
        signerPubkey = abi.encodePacked(governance);
        signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, signerPubkey));

        deployLocal = new DeployLocal();
        (,,, mockModel, gate,,) = deployLocal.run();
        seamS6 = SeamS6AxiomaticCore(address(gate.seamS6()));
        seamS7 = SeamS7AuthorityVerifier(address(gate.seamS7()));
        modelId = deployLocal.DEFAULT_MODEL_ID();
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

    /// @notice Verifica reversão fail-closed quando `preregRefutationHash == bytes32(0)` no registro,
    ///         rejeição `REJECTED_MISSING_PREREG_REFUTATION` para registros legados sem digest válido
    ///         e aprovação no `ActionGate` apenas com `preregRefutationHash` válido ancorado no `seamDigest`.
    function testRejectsAuthorityWithoutPreregRefutationHash() public {
        bytes32 proposalHash = keccak256("proposal-prereg-refutation-required");
        _approveSeamS6(proposalHash);

        (bytes32 msgHash1, bytes memory sig1) = _signAction(proposalHash, 1);
        uint64 expiresAt = uint64(vm.getBlockTimestamp() + 1 hours);
        ISeamS7OperationalEnvelope.OperationalEnvelope memory env = _defaultEnvelope();

        ISeamS7.AuthorityGrant memory grantWithoutPrereg = ISeamS7.AuthorityGrant({
            proposalHash: proposalHash,
            modelId: modelId,
            messageHash: msgHash1,
            signerKey: signerKey,
            tokenDigest: keccak256("commit-cert-missing-prereg"),
            expiresAt: expiresAt,
            preregRefutationHash: bytes32(0)
        });

        // 1. Todas as rotas de registro devem reverter fail-closed com MissingPreregRefutationHash().
        vm.startPrank(governance);
        vm.expectRevert(ISeamS7.MissingPreregRefutationHash.selector);
        seamS7.registerAuthority(grantWithoutPrereg);

        vm.expectRevert(ISeamS7.MissingPreregRefutationHash.selector);
        seamS7.registerAuthorityWithEnvelope(grantWithoutPrereg, env);

        vm.expectRevert(ISeamS7.MissingPreregRefutationHash.selector);
        seamS7.registerAuthorityToken(grantWithoutPrereg);

        vm.expectRevert(ISeamS7.MissingPreregRefutationHash.selector);
        seamS7.registerAuthorityTokenWithEnvelope(grantWithoutPrereg, env);
        vm.stopPrank();

        // Ao longo dos 3 cenários (não registrado, válido e legado sem preregRefutationHash), chat() é invocado exatamente 1 vez.
        vm.expectCall(address(mockModel), abi.encodeWithSelector(IChatModel.chat.selector, PROMPT), 1);

        // Sem registro válido, ActionGate falha fechado em G_FAIL sem invocar chat().
        ActionGate.GateResult memory resUnreg = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig1,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resUnreg.approved, "ActionGate deve bloquear quando registro sem preregRefutationHash reverte");
        assertEq(resUnreg.reasonCode, ReasonCodes.REJECTED_SEAM_S7_FAILED);
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);

        // 2. Com preregRefutationHash válido, registro aprova e ancora seamDigest no ActionGate.
        ISeamS7.AuthorityGrant memory validGrant = ISeamS7.AuthorityGrant({
            proposalHash: proposalHash,
            modelId: modelId,
            messageHash: msgHash1,
            signerKey: signerKey,
            tokenDigest: keccak256("commit-cert-valid-prereg"),
            expiresAt: expiresAt,
            preregRefutationHash: PREREG_REFUTATION_HASH_A
        });

        bytes32 expectedEnvelopeDigest = seamS7.computeEnvelopeDigest(env);
        bytes32 expectedSeamDigest = seamS7.computeAuthorityDigestWithEnvelope(
            proposalHash,
            modelId,
            msgHash1,
            signerKey,
            validGrant.tokenDigest,
            expiresAt,
            expectedEnvelopeDigest,
            PREREG_REFUTATION_HASH_A
        );

        vm.prank(governance);
        bytes32 registeredDigest = seamS7.registerAuthorityTokenWithEnvelope(validGrant, env);
        assertEq(registeredDigest, expectedSeamDigest, "seamDigest deve incluir preregRefutationHash");

        bytes32 bindingKey1 = seamS7.computeBindingKey(proposalHash, modelId, msgHash1, signerKey);
        assertEq(
            seamS7.getPreregRefutationHash(bindingKey1),
            PREREG_REFUTATION_HASH_A,
            "preregRefutationHash armazenado deve coincidir"
        );

        (bool verified, bytes32 verifyReason, bytes32 verifyDigest) =
            seamS7.verifySeamS7(proposalHash, modelId, msgHash1, signerKey);
        assertTrue(verified, "verifySeamS7 deve aprovar com preregRefutationHash valido");
        assertEq(verifyReason, ReasonCodes.APPROVED);
        assertEq(verifyDigest, expectedSeamDigest);

        ActionGate.GateResult memory resOk = gate.executeAction(
            proposalHash,
            modelId,
            1,
            PROMPT,
            sig1,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertTrue(resOk.approved, "ActionGate deve aprovar concessao com preregRefutationHash valido");
        assertEq(resOk.reasonCode, ReasonCodes.APPROVED);
        assertEq(
            gate.receiptSeamS7Digest(resOk.receiptHash),
            expectedSeamDigest,
            "recibo do ActionGate deve ancorar seamDigest vinculado ao preregRefutationHash"
        );

        // 3. Registro legado em storage sem preregRefutationHash falha fechado com REJECTED_MISSING_PREREG_REFUTATION.
        (bytes32 msgHash2, bytes memory sig2) = _signAction(proposalHash, 2);
        ISeamS7.AuthorityGrant memory legacySimGrant = ISeamS7.AuthorityGrant({
            proposalHash: proposalHash,
            modelId: modelId,
            messageHash: msgHash2,
            signerKey: signerKey,
            tokenDigest: keccak256("commit-cert-legacy-storage"),
            expiresAt: expiresAt,
            preregRefutationHash: PREREG_REFUTATION_HASH_A
        });

        vm.prank(governance);
        seamS7.registerAuthorityTokenWithEnvelope(legacySimGrant, env);

        bytes32 bindingKey2 = seamS7.computeBindingKey(proposalHash, modelId, msgHash2, signerKey);
        // Slot 1 corresponde ao mapping `attestations`; offset +2 corresponde ao campo `preregRefutationHash`.
        bytes32 recordBaseSlot = keccak256(abi.encode(bindingKey2, uint256(1)));
        bytes32 preregSlot = bytes32(uint256(recordBaseSlot) + 2);
        assertEq(vm.load(address(seamS7), preregSlot), PREREG_REFUTATION_HASH_A, "slot de preregRefutationHash");

        vm.store(address(seamS7), preregSlot, bytes32(0));
        assertEq(seamS7.getPreregRefutationHash(bindingKey2), bytes32(0), "simulacao de registro legado zerado");

        (bool legacyApproved, bytes32 legacyReason, bytes32 legacyDigest) =
            seamS7.verifySeamS7(proposalHash, modelId, msgHash2, signerKey);
        assertFalse(legacyApproved, "registro legado sem preregRefutationHash deve falhar fechado");
        assertEq(legacyReason, ReasonCodes.REJECTED_MISSING_PREREG_REFUTATION);
        assertEq(legacyDigest, bytes32(0));

        ISeamS7OperationalEnvelope.OperationalContext memory okCtx = ISeamS7OperationalEnvelope.OperationalContext({
            modelId: modelId, chainId: block.chainid, observedLatencyMs: 80, hardwareProfileHash: HW_PROFILE_SGX_H100
        });
        (
            bool envApproved,
            ISeamS7OperationalEnvelope.EnvelopeVerdict envVerdict,
            bytes32 envReason,
            bytes32 envDigest
        ) = seamS7.verifySeamS7WithEnvelope(proposalHash, modelId, msgHash2, signerKey, okCtx);
        assertFalse(envApproved, "verifySeamS7WithEnvelope deve rejeitar registro legado sem preregRefutationHash");
        assertEq(uint256(envVerdict), uint256(ISeamS7OperationalEnvelope.EnvelopeVerdict.REVOKE));
        assertEq(envReason, ReasonCodes.REJECTED_MISSING_PREREG_REFUTATION);
        assertEq(envDigest, bytes32(0));

        ActionGate.GateResult memory resLegacy = gate.executeAction(
            proposalHash,
            modelId,
            2,
            PROMPT,
            sig2,
            signerPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            gate.safetyPlane().currentPolicyEpoch().epochId
        );
        assertFalse(resLegacy.approved, "ActionGate deve bloquear registro legado sem preregRefutationHash");
        assertEq(resLegacy.reasonCode, ReasonCodes.REJECTED_MISSING_PREREG_REFUTATION);
        assertEq(gate.lastTerminalState(), ReasonCodes.G_FAIL);
    }

    /// @notice Garante que alterar `preregRefutationHash` altera deterministicamente o `seamDigest`
    ///         tanto em `registerAuthority` quanto em `registerAuthorityTokenWithEnvelope`.
    function testSeamDigestChangesWithPreregRefutationHash() public {
        bytes32 proposalHash = keccak256("proposal-prereg-digest-separation");
        (bytes32 msgHash,) = _signAction(proposalHash, 1);
        uint64 expiresAt = uint64(vm.getBlockTimestamp() + 1 hours);
        bytes32 tokenDigest = keccak256("commit-cert-digest-separation");
        ISeamS7OperationalEnvelope.OperationalEnvelope memory env = _defaultEnvelope();
        bytes32 envDigest = seamS7.computeEnvelopeDigest(env);

        bytes32 digestA = seamS7.computeAuthorityDigestWithEnvelope(
            proposalHash, modelId, msgHash, signerKey, tokenDigest, expiresAt, envDigest, PREREG_REFUTATION_HASH_A
        );
        bytes32 digestB = seamS7.computeAuthorityDigestWithEnvelope(
            proposalHash, modelId, msgHash, signerKey, tokenDigest, expiresAt, envDigest, PREREG_REFUTATION_HASH_B
        );
        assertTrue(digestA != digestB, "seamDigest com envelope deve depender de preregRefutationHash");

        vm.prank(governance);
        seamS7.registerAuthority(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash,
                signerKey: signerKey,
                tokenDigest: tokenDigest,
                expiresAt: expiresAt,
                preregRefutationHash: PREREG_REFUTATION_HASH_A
            })
        );
        (bool okA,, bytes32 seamDigestA) = seamS7.verifySeamS7(proposalHash, modelId, msgHash, signerKey);
        assertTrue(okA);

        vm.prank(governance);
        seamS7.registerAuthority(
            ISeamS7.AuthorityGrant({
                proposalHash: proposalHash,
                modelId: modelId,
                messageHash: msgHash,
                signerKey: signerKey,
                tokenDigest: tokenDigest,
                expiresAt: expiresAt,
                preregRefutationHash: PREREG_REFUTATION_HASH_B
            })
        );
        (bool okB,, bytes32 seamDigestB) = seamS7.verifySeamS7(proposalHash, modelId, msgHash, signerKey);
        assertTrue(okB);
        assertTrue(seamDigestA != seamDigestB, "seamDigest de registerAuthority deve depender de preregRefutationHash");
    }
}
