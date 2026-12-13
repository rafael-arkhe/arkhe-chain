// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ActionGate} from "@agi-n1-src/ActionGate.sol";
import {ReasonCodes} from "@agi-n1-src/ReasonCodes.sol";
import {ISafetyPlaneGate, SafetyPlane} from "@agi-n1-src/SafetyPlane.sol";

/// @notice Mock de SafetyPlane que reverte para testar modo fail-closed em G1.
contract RevertingSafetyPlaneGate is ISafetyPlaneGate {
    function isActionAllowed(bytes32, bytes32) external pure override returns (bool, bytes32) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }
}

/// @notice Mock de ISignatureVerifier que reverte para testar modo fail-closed em G2.
contract RevertingSignatureVerifier is ISignatureVerifier {
    function verify(bytes32, bytes calldata, bytes calldata, bytes32)
        external
        pure
        override
        returns (bool, bytes32)
    {
        revert("SIGNATURE_VERIFIER_UNAVAILABLE");
    }
}

/// @notice Mock de ModelRegistry que reverte em resolve() para testar modo fail-closed em G4.
contract RevertingModelRegistry {
    function resolve(bytes32) external pure returns (address) {
        revert("MODEL_REGISTRY_UNAVAILABLE");
    }
}

/// @title ActionGateFailClosedTest
/// @notice Suíte com os 7 testes obrigatórios do pipeline fail-closed G1 -> G2 -> G3 -> G4 do AGI-N1.
contract ActionGateFailClosedTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;
    uint256 private constant SECOND_GUARDIAN_PK = 0x5AFE02;
    uint256 private constant ATTACKER_PK = 0xBAD001;

    bytes32 private constant GATE_VERSION = keccak256("agi-n1-gate-v1");
    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    bytes32 private constant MODEL_ID = keccak256("arkhe-agi-n1:1.0.0");
    bytes32 private constant UNKNOWN_MODEL_ID = keccak256("arkhe-agi-n1:9.9.9-unknown");
    address private constant MODEL_IMPL = address(0x1001);

    bytes32 private constant PROPOSAL_HASH = keccak256("proposal-n1-001");
    bytes private constant PAYLOAD = bytes("atendimento-n1-acao-verificada");

    ECDSAVerifier private verifier;
    ModelRegistry private modelRegistry;
    SafetyPlane private safetyPlane;
    ActionGate private gate;

    address private signer;
    address private guardian;
    address private secondGuardian;
    address private attacker;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        guardian = vm.addr(GUARDIAN_PK);
        secondGuardian = vm.addr(SECOND_GUARDIAN_PK);
        attacker = vm.addr(ATTACKER_PK);

        verifier = new ECDSAVerifier();
        modelRegistry = new ModelRegistry();
        modelRegistry.setModel(MODEL_ID, MODEL_IMPL);

        safetyPlane = new SafetyPlane(verifier, guardian);
        safetyPlane.setGuardian(secondGuardian, true);

        gate = new ActionGate(safetyPlane, verifier, modelRegistry, GATE_VERSION, POLICY_ID);
    }

    function _signAction(
        ActionGate targetGate,
        uint256 pk,
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes memory payload
    ) internal view returns (bytes memory) {
        bytes32 digest = targetGate.computeMessageHash(proposalHash, modelId, nonce, payload);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _signVeto(SafetyPlane targetSafety, uint256 pk, bytes32 proposalHash)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = targetSafety.computeVetoDigest(proposalHash);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// 1. Caminho feliz: G1 -> G2 -> G3 -> G4 aprova com nonce monotônico e modelo resolvido.
    function test_happy_path_approves_g1_to_g4() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig1 = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);

        ActionGate.GateResult memory res1 = gate.evaluateAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PAYLOAD,
            sig1,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertTrue(res1.approved);
        assertEq(res1.reasonCode, ReasonCodes.APPROVED);
        assertEq(res1.resolvedModel, MODEL_IMPL);
        assertEq(res1.nonce, 1);
        assertTrue(res1.receiptHash != bytes32(0));

        // Segundo nonce estritamente maior também deve ser aprovado.
        bytes32 proposal2 = keccak256("proposal-n1-002");
        bytes memory sig2 = _signAction(gate, SIGNER_PK, proposal2, MODEL_ID, 2, PAYLOAD);
        ActionGate.GateResult memory res2 = gate.evaluateAction(
            proposal2, MODEL_ID, 2, PAYLOAD, sig2, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertTrue(res2.approved);
        assertEq(res2.reasonCode, ReasonCodes.APPROVED);
        assertEq(res2.resolvedModel, MODEL_IMPL);
        assertEq(res2.nonce, 2);
    }

    /// 2. Veto assinado irreversível: exige assinatura válida de guardião e bloqueia permanentemente em G1.
    function test_signed_safety_veto_is_irreversible() public {
        // Guardião não autorizado é rejeitado.
        bytes memory attackerSig = _signVeto(safetyPlane, ATTACKER_PK, PROPOSAL_HASH);
        vm.expectRevert(abi.encodeWithSelector(SafetyPlane.UnauthorizedGuardian.selector, attacker));
        safetyPlane.recordSafetyVeto(
            PROPOSAL_HASH, attacker, attackerSig, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Assinatura inválida para guardião autorizado é rejeitada.
        bytes memory forgedGuardianSig = _signVeto(safetyPlane, ATTACKER_PK, PROPOSAL_HASH);
        vm.expectRevert(
            abi.encodeWithSelector(
                SafetyPlane.InvalidVetoSignature.selector, ReasonCodes.REJECTED_INVALID_SIGNATURE
            )
        );
        safetyPlane.recordSafetyVeto(
            PROPOSAL_HASH, guardian, forgedGuardianSig, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Guardião autorizado grava SAFETY_VETO com assinatura válida.
        bytes memory validVetoSig = _signVeto(safetyPlane, GUARDIAN_PK, PROPOSAL_HASH);
        safetyPlane.recordSafetyVeto(
            PROPOSAL_HASH, guardian, validVetoSig, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(safetyPlane.isVetoed(PROPOSAL_HASH));

        // Mesmo após o admin revogar o guardião, o SAFETY_VETO permanece irreversível.
        safetyPlane.setGuardian(guardian, false);
        assertTrue(safetyPlane.isVetoed(PROPOSAL_HASH));

        // ActionGate rejeita no G1 com SAFETY_VETO mesmo com assinatura, nonce e modelo válidos.
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory actionSig = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory res = gate.evaluateAction(
            PROPOSAL_HASH,
            MODEL_ID,
            1,
            PAYLOAD,
            actionSig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(res.resolvedModel, address(0));
    }

    /// 3. Tentativa de sobrescrita de veto: qualquer regravação de SAFETY_VETO para o mesmo proposalHash reverte.
    function test_safety_veto_cannot_be_overwritten() public {
        bytes memory firstSig = _signVeto(safetyPlane, GUARDIAN_PK, PROPOSAL_HASH);
        safetyPlane.recordSafetyVeto(
            PROPOSAL_HASH, guardian, firstSig, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        SafetyPlane.VetoRecord memory originalRecord = safetyPlane.getVeto(PROPOSAL_HASH);
        assertTrue(originalRecord.vetoed);
        assertEq(originalRecord.guardian, guardian);
        assertEq(originalRecord.reasonCode, ReasonCodes.SAFETY_VETO);

        // Mesmo guardião tentando sobrescrever o veto existente deve reverter.
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.SafetyVetoAlreadyRecorded.selector, PROPOSAL_HASH)
        );
        safetyPlane.recordSafetyVeto(
            PROPOSAL_HASH, guardian, firstSig, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Segundo guardião autorizado tentando sobrescrever o veto existente também deve reverter.
        bytes memory secondSig = _signVeto(safetyPlane, SECOND_GUARDIAN_PK, PROPOSAL_HASH);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.SafetyVetoAlreadyRecorded.selector, PROPOSAL_HASH)
        );
        safetyPlane.recordSafetyVeto(
            PROPOSAL_HASH, secondGuardian, secondSig, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        // Registro original permanece intacto.
        SafetyPlane.VetoRecord memory afterRecord = safetyPlane.getVeto(PROPOSAL_HASH);
        assertTrue(afterRecord.vetoed);
        assertEq(afterRecord.guardian, guardian);
        assertEq(afterRecord.vetoDigest, originalRecord.vetoDigest);
        assertEq(keccak256(afterRecord.signature), keccak256(originalRecord.signature));
    }

    /// 4. Assinatura inválida: rejeitada no G2 com REJECTED_INVALID_SIGNATURE sem avançar o nonce.
    function test_invalid_signature_rejected_at_g2() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        sig[0] = bytes1(uint8(sig[0]) ^ 0xFF);

        ActionGate.GateResult memory res = gate.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sig, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(res.resolvedModel, address(0));

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 5. Replay de nonce: reutilização de nonce igual ou inferior rejeitada no G3 com REJECTED_REPLAY_NONCE.
    function test_replay_nonce_rejected_at_g3() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig1 = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);

        ActionGate.GateResult memory firstRes = gate.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(firstRes.approved);

        // Replay do mesmo nonce 1 com assinatura válida deve falhar no G3.
        ActionGate.GateResult memory replayRes = gate.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(replayRes.approved);
        assertEq(replayRes.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);

        // Nonce 0 (inferior ao lastNonce) também deve falhar no G3.
        bytes memory sig0 = _signAction(gate, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 0, PAYLOAD);
        ActionGate.GateResult memory zeroRes = gate.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 0, PAYLOAD, sig0, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(zeroRes.approved);
        assertEq(zeroRes.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);
    }

    /// 6. Modelo desconhecido: rejeitado no G4 com REJECTED_UNKNOWN_MODEL sem avançar o nonce.
    function test_unknown_model_rejected_at_g4() public {
        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory sig =
            _signAction(gate, SIGNER_PK, PROPOSAL_HASH, UNKNOWN_MODEL_ID, 1, PAYLOAD);

        ActionGate.GateResult memory res = gate.evaluateAction(
            PROPOSAL_HASH,
            UNKNOWN_MODEL_ID,
            1,
            PAYLOAD,
            sig,
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertFalse(res.approved);
        assertEq(res.reasonCode, ReasonCodes.REJECTED_UNKNOWN_MODEL);
        assertEq(res.resolvedModel, address(0));

        bytes32 signerKey = keccak256(abi.encodePacked(ReasonCodes.SCHEME_ECDSA_SECP256K1, pubkey));
        assertEq(gate.lastNonce(signerKey), 0);
    }

    /// 7. Indisponibilidade fail-closed: reversão ou ausência de código em G1, G2 ou G4 retorna REJECTED_INDETERMINATE.
    function test_dependency_unavailability_returns_rejected_indeterminate() public {
        bytes memory pubkey = abi.encodePacked(signer);

        // Caso G1A: SafetyPlane reverte.
        ActionGate gateRevertingSafety = new ActionGate(
            new RevertingSafetyPlaneGate(), verifier, modelRegistry, GATE_VERSION, POLICY_ID
        );
        bytes memory sigG1A =
            _signAction(gateRevertingSafety, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory resG1A = gateRevertingSafety.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sigG1A, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resG1A.approved);
        assertEq(resG1A.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1B: SafetyPlane sem bytecode.
        ActionGate gateNoCodeSafety = new ActionGate(
            ISafetyPlaneGate(address(0xDEAD1)), verifier, modelRegistry, GATE_VERSION, POLICY_ID
        );
        bytes memory sigG1B =
            _signAction(gateNoCodeSafety, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory resG1B = gateNoCodeSafety.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sigG1B, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resG1B.approved);
        assertEq(resG1B.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G2A: ISignatureVerifier reverte.
        ActionGate gateRevertingVerifier = new ActionGate(
            safetyPlane, new RevertingSignatureVerifier(), modelRegistry, GATE_VERSION, POLICY_ID
        );
        bytes memory sigG2A =
            _signAction(gateRevertingVerifier, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory resG2A = gateRevertingVerifier.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sigG2A, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resG2A.approved);
        assertEq(resG2A.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G2B: ISignatureVerifier sem bytecode.
        ActionGate gateNoCodeVerifier = new ActionGate(
            safetyPlane,
            ISignatureVerifier(address(0xDEAD2)),
            modelRegistry,
            GATE_VERSION,
            POLICY_ID
        );
        bytes memory sigG2B =
            _signAction(gateNoCodeVerifier, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory resG2B = gateNoCodeVerifier.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sigG2B, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resG2B.approved);
        assertEq(resG2B.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G4A: ModelRegistry reverte.
        RevertingModelRegistry revertingRegistry = new RevertingModelRegistry();
        ActionGate gateRevertingRegistry = new ActionGate(
            safetyPlane,
            verifier,
            ModelRegistry(address(revertingRegistry)),
            GATE_VERSION,
            POLICY_ID
        );
        bytes memory sigG4A =
            _signAction(gateRevertingRegistry, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory resG4A = gateRevertingRegistry.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sigG4A, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resG4A.approved);
        assertEq(resG4A.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G4B: ModelRegistry sem bytecode.
        ActionGate gateNoCodeRegistry = new ActionGate(
            safetyPlane, verifier, ModelRegistry(address(0xDEAD3)), GATE_VERSION, POLICY_ID
        );
        bytes memory sigG4B =
            _signAction(gateNoCodeRegistry, SIGNER_PK, PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD);
        ActionGate.GateResult memory resG4B = gateNoCodeRegistry.evaluateAction(
            PROPOSAL_HASH, MODEL_ID, 1, PAYLOAD, sigG4B, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(resG4B.approved);
        assertEq(resG4B.reasonCode, ReasonCodes.REJECTED_INDETERMINATE);
    }
}
