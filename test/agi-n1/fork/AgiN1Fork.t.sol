// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {AgiN1ActionGate} from "@agi-n1/AgiN1ActionGate.sol";
import {AgiN1SafetyPlane} from "@agi-n1/AgiN1SafetyPlane.sol";
import {
    AgiN1ReasonCodes,
    GateDecision,
    IAgiN1SafetyPlane,
    IModelVersionRegistry,
    Proposal
} from "@agi-n1/AgiN1Types.sol";
import {ModelVersionRegistry} from "@agi-n1/ModelVersionRegistry.sol";

/// @title AgiN1ForkTest
/// @notice Validação fork M4 fail-closed do fluxo AGI-N1 contra bloco pinado na Arbitrum Sepolia (chainId 421614).
/// @dev Nunca chama `vm.skip(true)`: falha explicitamente se `RPC_URL` ou `PINNED_BLOCK` estiver ausente ou inválido.
contract AgiN1ForkTest is Test {
    uint256 private constant ARBITRUM_SEPOLIA_CHAIN_ID = 421614;

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "1.0.0";
    address private constant MODEL_IMPL = address(0x1001);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    string private constant POLICY_VERSION = "0.1.0";

    bytes32 private constant ACTION_READ = keccak256("READ_QUERY");
    bytes32 private constant ACTION_SAFETY_BLOCKED = keccak256("UNSAFE_EXECUTION");
    bytes32 private constant CONSENT_SCOPE = keccak256("consent-lgpd-v1");

    /// @notice Executa o fluxo completo AGI-N1 (aprovação, violação de política e veto assinado) no bloco pinado.
    function testFork_agiN1FlowOnArbitrumSepoliaPinnedBlock() public {
        string memory rpcUrl = vm.envString("RPC_URL");
        uint256 pinnedBlock = vm.envUint("PINNED_BLOCK");

        require(bytes(rpcUrl).length > 0, "RPC_URL obrigatorio para teste fork M4 AGI-N1");
        require(pinnedBlock > 0, "PINNED_BLOCK obrigatorio (> 0) para teste fork M4 AGI-N1");

        vm.createSelectFork(rpcUrl, pinnedBlock);

        assertEq(
            block.chainid,
            ARBITRUM_SEPOLIA_CHAIN_ID,
            "fork deve apontar para Arbitrum Sepolia (chainId 421614)"
        );
        assertEq(block.number, pinnedBlock, "numero do bloco fork deve corresponder a PINNED_BLOCK");

        address signer = vm.addr(SIGNER_PK);
        address guardian = vm.addr(GUARDIAN_PK);

        ECDSAVerifier verifier = new ECDSAVerifier();
        ModelRegistry agievmRegistry = new ModelRegistry();
        ModelVersionRegistry versionRegistry = new ModelVersionRegistry(agievmRegistry);
        agievmRegistry.setGateAdapter(address(versionRegistry));
        versionRegistry.registerModel(MODEL_NAME, MODEL_VERSION, MODEL_IMPL);
        versionRegistry.promote(MODEL_NAME, MODEL_VERSION);

        AgiN1SafetyPlane safetyPlane = new AgiN1SafetyPlane(verifier, guardian, 8000);
        safetyPlane.setActionTypeAllowed(ACTION_READ, true);

        AgiN1ActionGate gate = new AgiN1ActionGate(
            verifier,
            IModelVersionRegistry(address(versionRegistry)),
            IAgiN1SafetyPlane(address(safetyPlane)),
            POLICY_ID,
            POLICY_VERSION,
            5000,
            8000,
            1
        );

        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("agi-n1-fork-evidence-1");

        // 1. Aprovação completa G1 -> G2 -> G3 -> G4 vinculada ao chainId 421614.
        Proposal memory proposal1 = Proposal({
            model_name: MODEL_NAME,
            model_version: MODEL_VERSION,
            context_hash: keccak256("agi-n1-fork-proposal-1"),
            payload: bytes("agi-n1-m4-fork-check"),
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
        bytes32 digest1 = gate.computeSigningDigest(proposal1.context_hash, proposal1.payload);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(SIGNER_PK, digest1);

        GateDecision memory approvedRes = gate.evaluate(proposal1, abi.encodePacked(r1, s1, v1));
        assertTrue(approvedRes.approved);
        assertEq(approvedRes.reason_code, ReasonCodes.APPROVED);
        assertEq(approvedRes.receipt.model_version, MODEL_VERSION);

        // 2. Evidência insuficiente rejeitada no G4.
        Proposal memory proposalLowEvidence = proposal1;
        proposalLowEvidence.evidence_coverage = 5000;
        GateDecision memory lowEvidenceRes =
            gate.evaluate(proposalLowEvidence, abi.encodePacked(r1, s1, v1));
        assertFalse(lowEvidenceRes.approved);
        assertEq(lowEvidenceRes.reason_code, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);

        // 3. Veto de segurança assinado por guardião bloqueia no G2 com REJECTED_SAFETY_VETO.
        Proposal memory proposal2 = proposal1;
        proposal2.context_hash = keccak256("agi-n1-fork-proposal-2");
        proposal2.action_type = ACTION_SAFETY_BLOCKED;

        bytes32 vetoHash =
            safetyPlane.computeVetoHash(proposal2, safetyPlane.VETO_REASON_ACTION_NOT_ALLOWED());
        (uint8 vv, bytes32 vr, bytes32 vs) = vm.sign(GUARDIAN_PK, vetoHash);
        safetyPlane.registerVetoSignature(vetoHash, abi.encodePacked(vr, vs, vv));

        bytes32 digest2 = gate.computeSigningDigest(proposal2.context_hash, proposal2.payload);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(SIGNER_PK, digest2);

        GateDecision memory vetoedRes = gate.evaluate(proposal2, abi.encodePacked(r2, s2, v2));
        assertFalse(vetoedRes.approved);
        assertEq(vetoedRes.reason_code, AgiN1ReasonCodes.REJECTED_SAFETY_VETO);
        assertEq(vetoedRes.receipt.safety_plane_decision.veto_hash, vetoHash);
    }
}
