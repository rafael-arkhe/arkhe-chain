// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {AgiN1ActionGate} from "@agi-n1/AgiN1ActionGate.sol";
import {AgiN1SafetyPlane} from "@agi-n1/AgiN1SafetyPlane.sol";
import {
    AgiN1ReasonCodes,
    GateDecision,
    IAgiN1SafetyPlane,
    IModelVersionRegistry,
    Proposal,
    SafetyDecision
} from "@agi-n1/AgiN1Types.sol";
import {ModelVersionRegistry} from "@agi-n1/ModelVersionRegistry.sol";

/// @notice Mock de IAgiN1SafetyPlane que reverte para testar modo fail-closed em G2.
contract RevertingAgiN1SafetyPlane is IAgiN1SafetyPlane {
    function evaluate(Proposal calldata) external pure override returns (SafetyDecision memory) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }
}

/// @notice Mock de ISignatureVerifier que reverte para testar modo fail-closed em G1.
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

/// @notice Mock de IModelVersionRegistry que reverte em resolve() para testar modo fail-closed em G1.
contract RevertingModelVersionRegistry is IModelVersionRegistry {
    function resolve(string calldata, string calldata)
        external
        pure
        override
        returns (address, string memory, bool)
    {
        revert("MODEL_REGISTRY_UNAVAILABLE");
    }
}

/// @title ActionGateFailClosedTest
/// @notice Suíte fail-closed do pipeline G1 -> G2 -> G3 -> G4 sobre os contratos registrados
///         `AgiN1ActionGate`, `AgiN1SafetyPlane` e `ModelVersionRegistry`.
contract ActionGateFailClosedTest is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;
    uint256 private constant ATTACKER_PK = 0xBAD001;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "1.0.0";
    string private constant UNKNOWN_MODEL_VERSION = "9.9.9-unknown";
    address private constant MODEL_IMPL = address(0x1001);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    string private constant POLICY_VERSION = "0.1.0";

    uint16 private constant SAFETY_MAX_RISK = 8000;
    uint16 private constant POLICY_MAX_RISK = 5000;
    uint16 private constant MIN_EVIDENCE_COVERAGE = 8000;
    uint256 private constant MIN_EVIDENCE_REFS = 1;

    bytes32 private constant ACTION_READ = keccak256("READ_QUERY");
    bytes32 private constant ACTION_WRITE_ALLOWED = keccak256("WRITE_LEDGER");
    bytes32 private constant ACTION_WRITE_DENIED = keccak256("WRITE_ADMIN_OVERRIDE");
    bytes32 private constant ACTION_SAFETY_BLOCKED = keccak256("UNSAFE_EXECUTION");

    bytes32 private constant CONTEXT_HASH = keccak256("proposal-n1-001");
    bytes private constant PAYLOAD = bytes("atendimento-n1-acao-verificada");
    bytes32 private constant CONSENT_SCOPE = keccak256("consent-lgpd-v1");

    ECDSAVerifier private verifier;
    ModelRegistry private agievmRegistry;
    ModelVersionRegistry private versionRegistry;
    AgiN1SafetyPlane private safetyPlane;
    AgiN1ActionGate private gate;

    address private signer;
    address private guardian;
    address private attacker;

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        guardian = vm.addr(GUARDIAN_PK);
        attacker = vm.addr(ATTACKER_PK);

        verifier = new ECDSAVerifier();
        agievmRegistry = new ModelRegistry();
        versionRegistry = new ModelVersionRegistry(agievmRegistry);
        agievmRegistry.setGateAdapter(address(versionRegistry));
        versionRegistry.setMetacognitiveGate(address(this));
        versionRegistry.registerModel(MODEL_NAME, MODEL_VERSION, MODEL_IMPL);
        versionRegistry.promote(MODEL_NAME, MODEL_VERSION);

        safetyPlane = new AgiN1SafetyPlane(verifier, guardian, SAFETY_MAX_RISK);
        safetyPlane.setActionTypeAllowed(ACTION_READ, true);
        safetyPlane.setActionTypeAllowed(ACTION_WRITE_ALLOWED, true);
        safetyPlane.setActionTypeAllowed(ACTION_WRITE_DENIED, true);

        gate = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gate.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
    }

    function _baseProposal() internal view returns (Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-doc-001");
        p = Proposal({
            model_name: MODEL_NAME,
            model_version: MODEL_VERSION,
            context_hash: CONTEXT_HASH,
            payload: PAYLOAD,
            action_type: ACTION_READ,
            is_write_action: false,
            risk_score: 2000,
            evidence_refs: refs,
            evidence_coverage: 9000,
            pii_exposed: false,
            consent_scope: CONSENT_SCOPE,
            pubkey: abi.encodePacked(signer),
            signature_scheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _signProposal(AgiN1ActionGate targetGate, uint256 pk, Proposal memory p)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = targetGate.computeSigningDigest(p.context_hash, p.payload);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// 1. Caminho feliz: G1 -> G2 -> G3 -> G4 aprova e sela o recibo com metadados exatos.
    function test_happy_path_approves_g1_to_g4() public {
        Proposal memory p = _baseProposal();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertTrue(decision.approved);
        assertEq(decision.reason_code, ReasonCodes.APPROVED);
        assertEq(decision.receipt.decision_code, AgiN1ReasonCodes.APPROVED);
        assertEq(decision.receipt.model_version, MODEL_VERSION);
        assertTrue(decision.receipt.receipt_hash != bytes32(0));
    }

    /// 2. Veto assinado do SafetyPlane em G2 é não sobrescrevível e exige assinatura válida do guardião.
    function test_signed_safety_veto_blocks_at_g2() public {
        Proposal memory p = _baseProposal();
        p.action_type = ACTION_SAFETY_BLOCKED;

        bytes32 vetoHash =
            safetyPlane.computeVetoHash(p, safetyPlane.VETO_REASON_ACTION_NOT_ALLOWED());

        // Assinatura de atacante não autorizada deve reverter.
        (uint8 av, bytes32 ar, bytes32 as_) = vm.sign(ATTACKER_PK, vetoHash);
        vm.expectRevert(AgiN1SafetyPlane.InvalidVetoSignature.selector);
        safetyPlane.registerVetoSignature(vetoHash, abi.encodePacked(ar, as_, av));

        // Guardião autorizado registra assinatura de veto válida.
        (uint8 gv, bytes32 gr, bytes32 gs) = vm.sign(GUARDIAN_PK, vetoHash);
        bytes memory guardianSig = abi.encodePacked(gr, gs, gv);
        safetyPlane.registerVetoSignature(vetoHash, guardianSig);

        bytes memory sig = _signProposal(gate, SIGNER_PK, p);
        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertFalse(decision.receipt.safety_plane_decision.approved);
        assertEq(decision.receipt.safety_plane_decision.veto_hash, vetoHash);
        assertEq(keccak256(decision.receipt.safety_plane_decision.signature), keccak256(guardianSig));
        assertTrue(safetyPlane.issuedVetos(vetoHash));
    }

    /// 3. Assinatura inválida é rejeitada no G1 com REJECTED_INVALID_SIGNATURE.
    function test_invalid_signature_rejected_at_g1() public {
        Proposal memory p = _baseProposal();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);
        sig[0] = bytes1(uint8(sig[0]) ^ 0xFF);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// 4. Modelo desconhecido ou alias mutável é rejeitado no G1 (fail-closed).
    function test_unknown_model_or_alias_rejected_at_g1() public {
        Proposal memory pUnknown = _baseProposal();
        pUnknown.model_version = UNKNOWN_MODEL_VERSION;
        bytes memory sigUnknown = _signProposal(gate, SIGNER_PK, pUnknown);

        GateDecision memory resUnknown = gate.evaluate(pUnknown, sigUnknown);
        assertFalse(resUnknown.approved);
        assertEq(resUnknown.reason_code, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE);

        Proposal memory pAlias = _baseProposal();
        pAlias.model_version = "latest";
        bytes memory sigAlias = _signProposal(gate, SIGNER_PK, pAlias);

        GateDecision memory resAlias = gate.evaluate(pAlias, sigAlias);
        assertFalse(resAlias.approved);
        assertEq(resAlias.reason_code, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    /// 5. Violação de política de risco ou ação de escrita não permitida é rejeitada em G3.
    function test_policy_violation_rejected_at_g3() public {
        Proposal memory pRisk = _baseProposal();
        pRisk.risk_score = POLICY_MAX_RISK + 1;
        bytes memory sigRisk = _signProposal(gate, SIGNER_PK, pRisk);

        GateDecision memory resRisk = gate.evaluate(pRisk, sigRisk);
        assertFalse(resRisk.approved);
        assertEq(resRisk.reason_code, ReasonCodes.REJECTED_POLICY_VIOLATION);

        Proposal memory pWrite = _baseProposal();
        pWrite.action_type = ACTION_WRITE_DENIED;
        pWrite.is_write_action = true;
        bytes memory sigWrite = _signProposal(gate, SIGNER_PK, pWrite);

        GateDecision memory resWrite = gate.evaluate(pWrite, sigWrite);
        assertFalse(resWrite.approved);
        assertEq(resWrite.reason_code, ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    /// 6. Evidência insuficiente é rejeitada em G4 com REJECTED_INSUFFICIENT_EVIDENCE.
    function test_insufficient_evidence_rejected_at_g4() public {
        Proposal memory p = _baseProposal();
        p.evidence_coverage = MIN_EVIDENCE_COVERAGE - 1;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);
        assertFalse(decision.approved);
        assertEq(decision.reason_code, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    /// 7. Indisponibilidade fail-closed: reversão ou ausência de código em G1 ou G2 retorna REJECTED_INDETERMINATE.
    function test_dependency_unavailability_returns_rejected_indeterminate() public {
        Proposal memory p = _baseProposal();

        // Caso G1A: ISignatureVerifier reverte.
        AgiN1ActionGate gateRevertingVerifier = new AgiN1ActionGate(
            new RevertingSignatureVerifier(),
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        GateDecision memory resG1A =
            gateRevertingVerifier.evaluate(p, _signProposal(gateRevertingVerifier, SIGNER_PK, p));
        assertFalse(resG1A.approved);
        assertEq(resG1A.reason_code, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1B: ISignatureVerifier sem bytecode.
        AgiN1ActionGate gateNoCodeVerifier = new AgiN1ActionGate(
            ISignatureVerifier(address(0xDEAD1)),
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        GateDecision memory resG1B =
            gateNoCodeVerifier.evaluate(p, _signProposal(gateNoCodeVerifier, SIGNER_PK, p));
        assertFalse(resG1B.approved);
        assertEq(resG1B.reason_code, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1C: IModelVersionRegistry reverte.
        AgiN1ActionGate gateRevertingRegistry = new AgiN1ActionGate(
            verifier,
            new RevertingModelVersionRegistry(),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        GateDecision memory resG1C =
            gateRevertingRegistry.evaluate(p, _signProposal(gateRevertingRegistry, SIGNER_PK, p));
        assertFalse(resG1C.approved);
        assertEq(resG1C.reason_code, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G1D: IModelVersionRegistry sem bytecode.
        AgiN1ActionGate gateNoCodeRegistry = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(0xDEAD2)),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        GateDecision memory resG1D =
            gateNoCodeRegistry.evaluate(p, _signProposal(gateNoCodeRegistry, SIGNER_PK, p));
        assertFalse(resG1D.approved);
        assertEq(resG1D.reason_code, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G2A: IAgiN1SafetyPlane reverte.
        AgiN1ActionGate gateRevertingSafety = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(versionRegistry)),
            new RevertingAgiN1SafetyPlane(),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        GateDecision memory resG2A =
            gateRevertingSafety.evaluate(p, _signProposal(gateRevertingSafety, SIGNER_PK, p));
        assertFalse(resG2A.approved);
        assertEq(resG2A.reason_code, ReasonCodes.REJECTED_INDETERMINATE);

        // Caso G2B: IAgiN1SafetyPlane sem bytecode.
        AgiN1ActionGate gateNoCodeSafety = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(0xDEAD3)),
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        GateDecision memory resG2B =
            gateNoCodeSafety.evaluate(p, _signProposal(gateNoCodeSafety, SIGNER_PK, p));
        assertFalse(resG2B.approved);
        assertEq(resG2B.reason_code, ReasonCodes.REJECTED_INDETERMINATE);
    }
}
