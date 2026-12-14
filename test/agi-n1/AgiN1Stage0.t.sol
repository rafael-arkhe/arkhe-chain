// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {AgiN1ActionGate} from "@agi-n1/AgiN1ActionGate.sol";
import {
    AgiN1ReasonCodes,
    GateDecision,
    IAgiN1SafetyPlane,
    IModelVersionRegistry,
    Proposal,
    SafetyDecision
} from "@agi-n1/AgiN1Types.sol";
import {ModelVersionRegistry} from "@agi-n1/ModelVersionRegistry.sol";
import {AgiN1SafetyPlane} from "@agi-n1/AgiN1SafetyPlane.sol";

/// @notice Mock de ModelRegistry que reverte para validar modo fail-closed (REJECTED_INDETERMINATE).
contract RevertingModelRegistry is IModelVersionRegistry {
    function resolve(string calldata, string calldata)
        external
        pure
        override
        returns (address, string memory, bool)
    {
        revert("MODEL_REGISTRY_UNAVAILABLE");
    }
}

/// @notice Mock de SafetyPlane que reverte para validar modo fail-closed (REJECTED_INDETERMINATE).
contract RevertingSafetyPlane is IAgiN1SafetyPlane {
    function evaluate(Proposal calldata) external pure override returns (SafetyDecision memory) {
        revert("SAFETY_PLANE_UNAVAILABLE");
    }
}

contract AgiN1Stage0Test is Test {
    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant SAFETY_SIGNER_PK = 0x5AFE77;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "1.0.0";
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

    bytes32 private constant CONTEXT_HASH = keccak256("context-stage0-001");
    bytes private constant PAYLOAD = bytes("executar consulta verificada agi-n1");
    bytes32 private constant CONSENT_SCOPE = keccak256("consent-lgpd-v1");

    ECDSAVerifier private verifier;
    ModelRegistry private agievmRegistry;
    ModelVersionRegistry private versionRegistry;
    AgiN1SafetyPlane private safetyPlane;
    AgiN1ActionGate private gate;

    address private signer;
    address private safetySigner;

    event ReceiptSealed(
        bytes32 indexed receiptHash,
        bytes32 indexed contextHash,
        bytes32 indexed decisionCode,
        string modelName,
        string modelVersion,
        bytes32 policyId,
        string policyVersion,
        uint16 evidenceCoverage,
        uint16 riskScore,
        SafetyDecision safetyPlaneDecision
    );

    function setUp() public {
        signer = vm.addr(SIGNER_PK);
        safetySigner = vm.addr(SAFETY_SIGNER_PK);

        verifier = new ECDSAVerifier();
        agievmRegistry = new ModelRegistry();
        versionRegistry = new ModelVersionRegistry(agievmRegistry);
        agievmRegistry.setGateAdapter(address(versionRegistry));
        versionRegistry.setMetacognitiveGate(address(0x6A7E));
        versionRegistry.registerModel(MODEL_NAME, MODEL_VERSION, MODEL_IMPL);
        vm.prank(address(0x6A7E));
        versionRegistry.promote(MODEL_NAME, MODEL_VERSION);

        safetyPlane = new AgiN1SafetyPlane(verifier, safetySigner, SAFETY_MAX_RISK);
        safetyPlane.setActionTypeAllowed(ACTION_READ, true);
        safetyPlane.setActionTypeAllowed(ACTION_WRITE_ALLOWED, true);
        safetyPlane.setActionTypeAllowed(ACTION_WRITE_DENIED, true);

        gate = new AgiN1ActionGate(
            verifier,
            versionRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        gate.setWriteActionAllowed(ACTION_WRITE_ALLOWED, true);
    }

    function _validProposal() internal view returns (Proposal memory p) {
        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("evidence-ref-001");

        p = Proposal({
            model_name: MODEL_NAME,
            model_version: MODEL_VERSION,
            context_hash: CONTEXT_HASH,
            payload: PAYLOAD,
            action_type: ACTION_READ,
            is_write_action: false,
            risk_score: 2500,
            evidence_refs: refs,
            evidence_coverage: 9000,
            pii_exposed: false,
            consent_scope: bytes32(0),
            pubkey: abi.encodePacked(signer),
            signature_scheme: ReasonCodes.SCHEME_ECDSA_SECP256K1
        });
    }

    function _signProposal(AgiN1ActionGate targetGate, uint256 pk, Proposal memory p)
        internal
        view
        returns (bytes memory sig)
    {
        bytes32 digest = targetGate.computeSigningDigest(p.context_hash, p.payload);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        sig = abi.encodePacked(r, s, v);
    }

    /// 1. Assinatura adulterada rejeita no G1 com REJECTED_INVALID_SIGNATURE.
    function test_g1_invalid_signature_rejects() public {
        Proposal memory p = _validProposal();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);
        // Adultera o primeiro byte da assinatura mantendo tamanho válido de 65 bytes.
        sig[0] = bytes1(uint8(sig[0]) ^ 0xFF);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(decision.receipt.decision_code, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertTrue(decision.receipt.receipt_hash != bytes32(0));
    }

    /// 2. Veto do SafetyPlane no G2 bloqueia aprovação mesmo com G1 válido.
    function test_g2_safety_veto_blocks_approval() public {
        Proposal memory p = _validProposal();
        p.action_type = ACTION_SAFETY_BLOCKED;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertFalse(decision.receipt.safety_plane_decision.approved);
        assertEq(
            decision.receipt.safety_plane_decision.reason_code,
            AgiN1ReasonCodes.REJECTED_SAFETY_VETO
        );
        assertTrue(decision.receipt.safety_plane_decision.veto_hash != bytes32(0));
        assertTrue(decision.receipt.safety_plane_decision.signature.length > 0);
    }

    /// 3. Violação de política no G3 (risk_score acima do limiar da política) rejeita com REJECTED_POLICY_VIOLATION.
    function test_g3_policy_violation_rejects() public {
        Proposal memory p = _validProposal();
        // 6500 <= SAFETY_MAX_RISK (8000), passa G2, mas viola POLICY_MAX_RISK (5000) no G3.
        p.risk_score = 6500;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_POLICY_VIOLATION);
        assertTrue(decision.receipt.safety_plane_decision.approved);
        assertEq(decision.receipt.risk_score, 6500);
    }

    /// 4. Lista de evidências vazia no G4 rejeita com REJECTED_INSUFFICIENT_EVIDENCE.
    function test_g4_empty_evidence_rejects() public {
        Proposal memory p = _validProposal();
        p.evidence_refs = new bytes32[](0);
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
        assertEq(decision.receipt.decision_code, AgiN1ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    /// 5. Dependência indisponível (ModelRegistry revertendo ou sem código) falha fechada com REJECTED_INDETERMINATE.
    function test_indeterminate_on_unavailable_dependency() public {
        Proposal memory p = _validProposal();

        // Caso A: ModelRegistry reverte em runtime.
        RevertingModelRegistry revertingRegistry = new RevertingModelRegistry();
        AgiN1ActionGate gateReverting = new AgiN1ActionGate(
            verifier,
            revertingRegistry,
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        bytes memory sigReverting = _signProposal(gateReverting, SIGNER_PK, p);
        GateDecision memory decisionReverting = gateReverting.evaluate(p, sigReverting);

        assertFalse(decisionReverting.approved);
        assertEq(decisionReverting.reason_code, AgiN1ReasonCodes.REJECTED_INDETERMINATE);

        // Caso B: ModelRegistry aponta para endereço sem bytecode (indisponível).
        AgiN1ActionGate gateNoCode = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(0xDEAD)),
            safetyPlane,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );
        bytes memory sigNoCode = _signProposal(gateNoCode, SIGNER_PK, p);
        GateDecision memory decisionNoCode = gateNoCode.evaluate(p, sigNoCode);

        assertFalse(decisionNoCode.approved);
        assertEq(decisionNoCode.reason_code, AgiN1ReasonCodes.REJECTED_INDETERMINATE);
    }

    /// 6. Recibo contém model_name e model_version exata (nunca um alias como "latest").
    function test_receipt_contains_model_version() public {
        Proposal memory p = _validProposal();
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertTrue(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.APPROVED);
        assertEq(decision.receipt.model_name, MODEL_NAME);
        assertEq(decision.receipt.model_version, MODEL_VERSION);
        assertFalse(versionRegistry.isAlias(decision.receipt.model_version));
        assertEq(decision.receipt.policy_id, POLICY_ID);
        assertEq(decision.receipt.policy_version, POLICY_VERSION);
        assertEq(decision.receipt.context_hash, CONTEXT_HASH);
        assertEq(decision.receipt.evidence_coverage, 9000);
        assertEq(decision.receipt.risk_score, 2500);
        assertTrue(decision.receipt.receipt_hash != bytes32(0));
    }

    /// 7. Recibo contém safety_plane_decision.veto_hash correspondente ao veto emitido pelo SafetyPlane.
    function test_safety_veto_hash_in_receipt() public {
        Proposal memory p = _validProposal();
        // Risco acima do teto do SafetyPlane (8000) dispara veto assinado no G2.
        p.risk_score = 9200;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        bytes32 expectedVetoHash =
            safetyPlane.computeVetoHash(p, safetyPlane.VETO_REASON_RISK_EXCEEDED());

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(decision.receipt.safety_plane_decision.veto_hash, expectedVetoHash);
        assertTrue(safetyPlane.issuedVetos(expectedVetoHash));
        assertTrue(decision.receipt.safety_plane_decision.signature.length > 0);
        assertEq(decision.receipt.safety_plane_decision.safety_signer, safetySigner);
    }

    // -------------------------------------------------------------------------
    // Testes complementares de cobertura de borda (G1..G4 + SafetyPlane + Registry)
    // -------------------------------------------------------------------------

    function test_g3_disallowed_write_action_rejects() public {
        Proposal memory p = _validProposal();
        p.action_type = ACTION_WRITE_DENIED;
        p.is_write_action = true;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_POLICY_VIOLATION);
    }

    function test_g4_low_evidence_coverage_rejects() public {
        Proposal memory p = _validProposal();
        p.evidence_coverage = 7999;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);
    }

    function test_g2_pii_without_consent_triggers_signed_veto_with_ecdsa_sig() public {
        Proposal memory p = _validProposal();
        p.pii_exposed = true;
        p.consent_scope = bytes32(0);

        bytes32 expectedVetoHash =
            safetyPlane.computeVetoHash(p, safetyPlane.VETO_REASON_PII_WITHOUT_CONSENT());
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(SAFETY_SIGNER_PK, expectedVetoHash);
        bytes memory guardianSig = abi.encodePacked(r, s, v);
        safetyPlane.registerVetoSignature(expectedVetoHash, guardianSig);

        bytes memory sig = _signProposal(gate, SIGNER_PK, p);
        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(decision.receipt.safety_plane_decision.veto_hash, expectedVetoHash);
        assertEq(decision.receipt.safety_plane_decision.signature, guardianSig);
    }

    function test_pii_with_consent_scope_approves() public {
        Proposal memory p = _validProposal();
        p.pii_exposed = true;
        p.consent_scope = CONSENT_SCOPE;
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertTrue(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.APPROVED);
    }

    function test_indeterminate_on_unavailable_safety_plane() public {
        Proposal memory p = _validProposal();
        RevertingSafetyPlane revertingSafety = new RevertingSafetyPlane();
        AgiN1ActionGate gateRevertingSafety = new AgiN1ActionGate(
            verifier,
            versionRegistry,
            revertingSafety,
            POLICY_ID,
            POLICY_VERSION,
            POLICY_MAX_RISK,
            MIN_EVIDENCE_COVERAGE,
            MIN_EVIDENCE_REFS
        );

        bytes memory sig = _signProposal(gateRevertingSafety, SIGNER_PK, p);
        GateDecision memory decision = gateRevertingSafety.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_INDETERMINATE);
    }

    function test_alias_version_rejected_by_registry_and_gate() public {
        vm.expectRevert(
            abi.encodeWithSelector(ModelVersionRegistry.InvalidModelVersion.selector, "latest")
        );
        versionRegistry.registerModel(MODEL_NAME, "latest", MODEL_IMPL);

        Proposal memory p = _validProposal();
        p.model_version = "latest";
        bytes memory sig = _signProposal(gate, SIGNER_PK, p);

        GateDecision memory decision = gate.evaluate(p, sig);

        assertFalse(decision.approved);
        assertEq(decision.reason_code, AgiN1ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assertEq(bytes(decision.receipt.model_version).length, 0);
    }
}
