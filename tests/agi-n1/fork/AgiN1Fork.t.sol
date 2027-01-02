// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "@agievm/AegisPolicyRegistry.sol";
import {AgiN1GateFacade} from "@agievm/AgiN1GateFacade.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {ISafetyPlane} from "@agievm/ISafetyPlane.sol";
import {SafetyPlane} from "@agievm/SafetyPlane.sol";

/// @notice Interface mínima do precompile ArbSys (0x64) da Arbitrum para ler o bloco L2.
interface IArbSys {
    function arbBlockNumber() external view returns (uint256);
}

/// @title AgiN1ForkTest
/// @notice Validação fork M4 fail-closed do fluxo AGI-N1 contra bloco pinado na Arbitrum Sepolia (chainId 421614).
/// @dev Nunca chama `vm.skip(true)`: falha explicitamente se `RPC_URL` ou `PINNED_BLOCK` estiver ausente ou inválido.
contract AgiN1ForkTest is Test {
    uint256 private constant ARBITRUM_SEPOLIA_CHAIN_ID = 421614;
    address private constant ARBSYS_ADDRESS = address(0x64);

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;

    string private constant MODEL_NAME = "arkhe-agi-n1";
    string private constant MODEL_VERSION = "1.0.0";
    address private constant MODEL_IMPL = address(0x1001);

    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    string private constant POLICY_VERSION = "0.1.0";

    bytes32 private constant ACTION_READ = keccak256("READ_QUERY");

    /// @notice Executa o fluxo completo AGI-N1 (aprovação, evidência insuficiente e veto assinado) no bloco pinado.
    function testFork_agiN1FlowOnArbitrumSepoliaPinnedBlock() public {
        string memory rpcUrl = vm.envString("RPC_URL");
        uint256 pinnedBlock = vm.envUint("PINNED_BLOCK");

        require(bytes(rpcUrl).length > 0, "RPC_URL obrigatorio para teste fork M4 AGI-N1");
        require(pinnedBlock > 0, "PINNED_BLOCK obrigatorio (> 0) para teste fork M4 AGI-N1");

        vm.createSelectFork(rpcUrl, pinnedBlock);

        assertEq(block.chainid, ARBITRUM_SEPOLIA_CHAIN_ID, "fork deve apontar para Arbitrum Sepolia (chainId 421614)");
        assertEq(
            IArbSys(ARBSYS_ADDRESS).arbBlockNumber(),
            pinnedBlock,
            "numero do bloco L2 Arbitrum deve corresponder a PINNED_BLOCK"
        );
        assertGt(block.number, 0, "numero do bloco L1 no fork deve ser positivo");

        address signer = vm.addr(SIGNER_PK);
        address guardian = vm.addr(GUARDIAN_PK);

        ECDSAVerifier verifier = new ECDSAVerifier();
        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        ModelRegistry modelRegistry = new ModelRegistry();

        bytes32 modelId = modelRegistry.registerModelVersion(
            MODEL_NAME, MODEL_VERSION, MODEL_IMPL, keccak256("agi-n1-m4-fork-prereg-v1")
        );
        modelRegistry.pinModelVersion(MODEL_NAME, MODEL_VERSION);

        uint256 policyVersionNum = policyRegistry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.LOW,
            ACTION_READ,
            uint64(block.timestamp + 365 days),
            keccak256("agi-n1-m4-fork-policy")
        );

        SafetyPlane safetyPlane = new SafetyPlane(policyRegistry);
        safetyPlane.setSignatureVerifier(verifier);
        safetyPlane.configureWardenTriumvirate(guardian, address(0x2002), address(0x2003));
        safetyPlane.commitAtomicPolicyEpoch(
            ISafetyPlane.AtomicPolicyEpoch({
                epochId: 1,
                policyId: POLICY_ID,
                policyVersion: policyVersionNum,
                requireRegisteredClaim: false,
                requireActionScope: false,
                policyBundleHash: keccak256("agi-n1-m4-fork-policy"),
                activatedAt: 0
            })
        );
        safetyPlane.setModelAllowed(modelId, true);

        AgiN1GateFacade gate =
            new AgiN1GateFacade(verifier, modelRegistry, safetyPlane, POLICY_ID, POLICY_VERSION, 5000, 8000, 1);
        safetyPlane.setAuthorizedGate(address(gate));
        gate.setAuthorizedSigner(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(signer), true);

        bytes32[] memory refs = new bytes32[](1);
        refs[0] = keccak256("agi-n1-fork-evidence-1");

        AgiN1GateFacade.ComplianceContext memory compliance = AgiN1GateFacade.ComplianceContext({
            consentScope: bytes32(0),
            piiCommitment: bytes32(0),
            regulatoryTrailHash: keccak256("DECRETO_13135_2026_FORK"),
            piiExposed: false,
            piiSanitized: true,
            decree13135HumanOversight: true,
            lgpdAnonymizationOpinion: false
        });

        // 1. Aprovação completa G1 -> G2 -> G3 -> G4 vinculada ao chainId 421614.
        AgiN1GateFacade.Proposal memory proposal1 = AgiN1GateFacade.Proposal({
            proposalHash: keccak256("agi-n1-fork-proposal-1"),
            modelId: modelId,
            modelName: MODEL_NAME,
            modelVersion: MODEL_VERSION,
            contextHash: keccak256("agi-n1-fork-context-1"),
            payload: bytes("agi-n1-m4-fork-check"),
            actionType: ACTION_READ,
            riskScore: 2000,
            isWriteAction: false,
            evidenceRefs: refs,
            evidenceCoverage: 9000,
            pubkey: abi.encodePacked(signer),
            signatureScheme: ReasonCodes.SCHEME_ECDSA_SECP256K1,
            nonce: 1
        });
        bytes32 digest1 = gate.computeSigningDigest(proposal1, compliance);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(SIGNER_PK, digest1);

        AgiN1GateFacade.FacadeDecision memory approvedRes =
            gate.evaluateProposalWithCompliance(proposal1, compliance, abi.encodePacked(r1, s1, v1));
        assertTrue(approvedRes.approved);
        assertEq(approvedRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(approvedRes.receipt.modelVersion, MODEL_VERSION);
        assertEq(approvedRes.receipt.pinnedModelId, modelId);

        // 2. Evidência insuficiente rejeitada no G4.
        AgiN1GateFacade.Proposal memory proposalLowEvidence = proposal1;
        proposalLowEvidence.evidenceCoverage = 5000;
        proposalLowEvidence.nonce = 2;
        bytes32 digestLowEvidence = gate.computeSigningDigest(proposalLowEvidence, compliance);
        (uint8 vLow, bytes32 rLow, bytes32 sLow) = vm.sign(SIGNER_PK, digestLowEvidence);
        AgiN1GateFacade.FacadeDecision memory lowEvidenceRes =
            gate.evaluateProposalWithCompliance(proposalLowEvidence, compliance, abi.encodePacked(rLow, sLow, vLow));
        assertFalse(lowEvidenceRes.approved);
        assertEq(lowEvidenceRes.reasonCode, ReasonCodes.REJECTED_INSUFFICIENT_EVIDENCE);

        // 3. Veto de segurança assinado irreversível por guardião bloqueia no G2 com SAFETY_VETO.
        AgiN1GateFacade.Proposal memory proposal2 = proposal1;
        proposal2.proposalHash = keccak256("agi-n1-fork-proposal-2");
        proposal2.nonce = 3;

        bytes32 vetoDigest = safetyPlane.computeSignedVetoDigest(proposal2.proposalHash, ReasonCodes.SAFETY_VETO);
        (uint8 vv, bytes32 vr, bytes32 vs) = vm.sign(GUARDIAN_PK, vetoDigest);
        bytes32 recordedVetoHash = safetyPlane.recordSignedSafetyVeto(
            proposal2.proposalHash,
            ReasonCodes.SAFETY_VETO,
            abi.encodePacked(vr, vs, vv),
            abi.encodePacked(guardian),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        bytes32 digest2 = gate.computeSigningDigest(proposal2, compliance);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(SIGNER_PK, digest2);

        AgiN1GateFacade.FacadeDecision memory vetoedRes =
            gate.evaluateProposalWithCompliance(proposal2, compliance, abi.encodePacked(r2, s2, v2));
        assertFalse(vetoedRes.approved);
        assertEq(vetoedRes.reasonCode, ReasonCodes.SAFETY_VETO);
        assertEq(vetoedRes.receipt.safetyVetoHash, recordedVetoHash);
    }
}
