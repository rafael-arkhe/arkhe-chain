// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSchemeVerifier} from "@agievm/IProofSchemeVerifier.sol";
import {IWinterfellAttestationBridgeVerifier} from "@agievm/IWinterfellStarkVerifier.sol";
import {PqStarkVerifierAdapter} from "@agievm/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "@agievm/ProofSchemeRouter.sol";
import {ReasonCodes} from "@agievm/ReasonCodes.sol";
import {WinterfellAttestationBridgeVerifier} from "@agievm/WinterfellAttestationBridgeVerifier.sol";
import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {Governance} from "../Governance.sol";
import {ZkTestHelper} from "./ZkTestHelper.sol";

contract TargetMock {
    uint256 public value;
    address public allowedCaller;

    constructor(address _allowedCaller) {
        allowedCaller = _allowedCaller;
    }

    function setValue(uint256 newValue) external {
        require(msg.sender == allowedCaller, "only governance");
        value = newValue;
    }
}

contract GovernanceTest is ZkTestHelper {
    ArkheZkVerifier internal verifier;
    Governance internal governance;

    bytes32 internal bftVKey;
    bytes32 internal genesisValidatorSetHash = keccak256("openclaw-validator-set-epoch-1");
    uint64 internal constant INITIAL_EPOCH = 1;
    uint256 internal constant INITIAL_TOTAL_WEIGHT = 4; // 3f+1 with f=1, quorum > 2/3 => 3
    uint256 internal constant TIMELOCK_DELAY = 2 hours;

    uint256 internal constant ATTESTOR_1_PK = 0xA11CE1;
    uint256 internal constant ATTESTOR_2_PK = 0xA11CE2;
    uint256 internal constant ATTESTOR_3_PK = 0xA11CE3;
    bytes32 internal constant JUNO_SOURCE_CHAIN_ID = keccak256("juno-1:proof-scheme-router");
    uint32 internal constant PQ_STARK_SECURITY_BITS = 96;
    uint64 internal constant MAX_ATTESTATION_TTL_SECS = 1 hours;

    function setUp() public {
        bftVKey = _vkey("openclaw-bft-quorum-v1");
        verifier = new ArkheZkVerifier(address(this), _testVerifyingKey());
        governance = new Governance(
            verifier, bftVKey, genesisValidatorSetHash, INITIAL_EPOCH, INITIAL_TOTAL_WEIGHT, TIMELOCK_DELAY
        );
    }

    function _encodeBftPublicValues(
        bytes32 valSetHash,
        uint64 ep,
        bytes32 proposalId,
        uint64 round,
        bool approve,
        uint256 signedWeight,
        uint256 totalWeight
    ) internal view returns (bytes memory) {
        return abi.encode(
            Governance.BftQuorumPublicValues({
                workloadId: governance.BFT_QUORUM_WORKLOAD_ID(),
                abiVersion: governance.ZKVM_JOURNAL_ABI_VERSION(),
                chainId: block.chainid,
                governanceContract: address(governance),
                validatorSetHash: valSetHash,
                epoch: ep,
                proposalId: proposalId,
                round: round,
                approve: approve,
                signedWeight: signedWeight,
                totalWeight: totalWeight,
                certificateHash: keccak256(abi.encode(valSetHash, ep, proposalId, round, approve))
            })
        );
    }

    function testRatifyWithValidBftProofAndGasUnderLimit() public {
        bytes32 proposalId =
            governance.createProposal(keccak256("upgrade-model-policy"), "Approve OpenCLAW policy update", 1 days);

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            proposalId,
            1,
            true,
            3, // 3/4 > 2/3
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        uint256 gasBefore = gasleft();
        governance.ratifyWithProof(proposalId, pv, proof);
        uint256 gasUsed = gasBefore - gasleft();

        require(gasUsed < 350_000, "ratifyWithProof gas must stay under 350k");
        (,,, Governance.Status status,,,,,,,,,) = governance.proposals(proposalId);
        require(status == Governance.Status.Passed, "proposal must pass");
    }

    function testRejectsForgedProof() public {
        bytes32 proposalId = governance.createProposal(keccak256("forged-proposal"), "Forged proof test", 1 days);

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, proposalId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        // Proof generated for wrong vkey
        bytes memory forgedProof = _makeGroth16Proof(_vkey("wrong-vkey"), pv);

        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyWithProof(proposalId, pv, forgedProof);
    }

    function testRejectsWrongValidatorSetHash() public {
        bytes32 proposalId = governance.createProposal(keccak256("wrong-valset"), "Wrong validator set hash", 1 days);

        bytes memory pv = _encodeBftPublicValues(
            keccak256("attacker-validator-set"), INITIAL_EPOCH, proposalId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        vm.expectRevert(Governance.ValidatorSetHashMismatch.selector);
        governance.ratifyWithProof(proposalId, pv, proof);
    }

    function testRejectsStaleEpoch() public {
        bytes32 proposalId = governance.createProposal(keccak256("stale-epoch"), "Stale epoch test", 1 days);

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            0, // stale epoch != 1
            proposalId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        vm.expectRevert(Governance.StaleOrInvalidEpoch.selector);
        governance.ratifyWithProof(proposalId, pv, proof);
    }

    function testRejectsBelowQuorumCertificate() public {
        bytes32 proposalId = governance.createProposal(keccak256("low-quorum"), "Below 2/3 quorum test", 1 days);

        // 2 out of 4 is 50% (<= 2/3)
        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, proposalId, 1, true, 2, INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        vm.expectRevert(Governance.InsufficientBftQuorum.selector);
        governance.ratifyWithProof(proposalId, pv, proof);
    }

    function testEpochTransitionUpdatesValidatorSetAndBlocksStaleEpoch() public {
        bytes32 nextValSet = keccak256("openclaw-validator-set-epoch-2");
        bytes32 transitionId =
            governance.createEpochTransitionProposal(nextValSet, 2, 7, "Rotate committee to epoch 2", 1 days);

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, transitionId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);
        governance.ratifyWithProof(transitionId, pv, proof);

        require(governance.epoch() == 2, "epoch must advance to 2");
        require(governance.validatorSetHash() == nextValSet, "validatorSetHash must update");
        require(governance.totalValidatorWeight() == 7, "totalValidatorWeight must update");

        // Subsequent proposal cannot be ratified with old epoch 1
        bytes32 nextProp = governance.createProposal(keccak256("post-rotation"), "Epoch 2 prop", 1 days);
        bytes memory stalePv = _encodeBftPublicValues(nextValSet, 1, nextProp, 1, true, 5, 7);
        bytes memory staleProof = _makeGroth16Proof(bftVKey, stalePv);
        vm.expectRevert(Governance.StaleOrInvalidEpoch.selector);
        governance.ratifyWithProof(nextProp, stalePv, staleProof);
    }

    function testTimelockedActionProposalExecution() public {
        TargetMock target = new TargetMock(address(governance));
        bytes memory callData = abi.encodeCall(TargetMock.setValue, (777));

        bytes32 actionId = governance.createActionProposal(
            keccak256("set-value-777"), "Set target value to 777", 1 days, address(target), callData
        );

        bytes memory pv =
            _encodeBftPublicValues(genesisValidatorSetHash, INITIAL_EPOCH, actionId, 1, true, 3, INITIAL_TOTAL_WEIGHT);
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);
        governance.ratifyWithProof(actionId, pv, proof);

        // Must revert before timelock elapses
        vm.expectRevert(Governance.TimelockNotElapsed.selector);
        governance.executeProposal(actionId);

        // Advance past timelock delay and execute
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeProposal(actionId);
        require(target.value() == 777, "timelocked action must execute");
    }

    function _configureSlhDsaFallbackViaGovernance(
        IProofSchemeVerifier slhVerifier,
        bytes32 quorumRoot,
        bytes32 slhDsaVKey,
        bool enableStark
    ) internal {
        bytes memory cfgCallData = abi.encodeCall(
            Governance.configureSlhDsaEmergencyFallback, (slhVerifier, quorumRoot, slhDsaVKey, enableStark)
        );
        bytes32 cfgId = governance.createActionProposal(
            keccak256("configure-slh-dsa-emergency-fallback"),
            "Configure SLH-DSA emergency fallback (I-WG-06)",
            1 days,
            address(governance),
            cfgCallData
        );
        bytes memory pv = _encodeBftPublicValues(
            governance.validatorSetHash(), governance.epoch(), cfgId, 1, true, 3, governance.totalValidatorWeight()
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);
        governance.ratifyWithProof(cfgId, pv, proof);
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeProposal(cfgId);
    }

    function _encodeSlhDsaEmergencyPublicValues(
        bytes32 quorumRoot,
        uint64 currentEp,
        uint64 rotEp,
        bytes32 proposalId,
        bytes32 nextValSet,
        uint256 nextWeight,
        uint256 signedWeight,
        uint256 totalSlhWeight,
        bytes32 envHash
    ) internal view returns (bytes memory) {
        return abi.encode(
            Governance.SlhDsaEmergencyRotationPublicValues({
                chainId: block.chainid,
                governanceContract: address(governance),
                slhDsaQuorumRoot: quorumRoot,
                currentEpoch: currentEp,
                rotationEpoch: rotEp,
                proposalId: proposalId,
                nextValidatorSetHash: nextValSet,
                nextTotalWeight: nextWeight,
                signedWeight: signedWeight,
                totalSlhDsaWeight: totalSlhWeight,
                envelopeHash: envHash
            })
        );
    }

    function _deployRealPqStarkVerifierStack(bytes32 pinnedImageId)
        internal
        returns (
            ProofSchemeRouter router,
            PqStarkVerifierAdapter pqAdapter,
            WinterfellAttestationBridgeVerifier bridgeVerifier
        )
    {
        address[] memory attestors = new address[](3);
        attestors[0] = vm.addr(ATTESTOR_1_PK);
        attestors[1] = vm.addr(ATTESTOR_2_PK);
        attestors[2] = vm.addr(ATTESTOR_3_PK);

        bridgeVerifier = new WinterfellAttestationBridgeVerifier(
            address(this),
            pinnedImageId,
            PQ_STARK_SECURITY_BITS,
            JUNO_SOURCE_CHAIN_ID,
            MAX_ATTESTATION_TTL_SECS,
            attestors,
            2
        );
        pqAdapter =
            new PqStarkVerifierAdapter(address(this), pinnedImageId, PQ_STARK_SECURITY_BITS, address(bridgeVerifier));
        router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, false
        );
    }

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildSignedPqStarkEnvelope(
        WinterfellAttestationBridgeVerifier bridgeVerifier,
        bytes32 headerImageId,
        bytes32 programVKey,
        bytes32 publicValuesHash,
        bytes32 envelopeHash
    ) internal view returns (bytes memory) {
        bytes32[] memory publicInputs = governance.computeSlhDsaEmergencyPublicInputs(
            programVKey, publicValuesHash, envelopeHash
        );
        bytes16 finalState = bytes16(
            keccak256(abi.encode("ARKHE:SLH_DSA_STARK_FINAL_STATE:v1", programVKey, publicValuesHash, envelopeHash))
        );
        bytes32 sourceProofHash =
            keccak256(abi.encode("ARKHE:WINTERFELL_SOURCE_PROOF:v1", headerImageId, finalState, publicInputs));
        bytes32 commitment = bridgeVerifier.computeProofCommitment(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, finalState, publicInputs, sourceProofHash
        );
        uint64 attestedAt = uint64(block.timestamp);
        uint64 expiresAt = attestedAt + 600;
        bytes32 digest =
            bridgeVerifier.computeAttestationDigest(commitment, JUNO_SOURCE_CHAIN_ID, attestedAt, expiresAt);

        bytes[] memory signatures = new bytes[](2);
        signatures[0] = _signDigest(ATTESTOR_1_PK, digest);
        signatures[1] = _signDigest(ATTESTOR_2_PK, digest);

        IWinterfellAttestationBridgeVerifier.WinterfellBridgeAttestation memory att =
            IWinterfellAttestationBridgeVerifier.WinterfellBridgeAttestation({
                commitment: commitment,
                sourceProofHash: sourceProofHash,
                attestedAt: attestedAt,
                expiresAt: expiresAt,
                sourceChainId: JUNO_SOURCE_CHAIN_ID,
                signatures: signatures
            });
        return abi.encodePacked(headerImageId, finalState, abi.encode(att));
    }

    function testRatifyEmergencySlhDsaRotationWithValidProof() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-128s-quorum-root-v1");
        bytes32 slhDsaVKey = _vkey("arkhe-slh-dsa-emergency-stark-v1");
        bytes32 pinnedImageId = keccak256("arkhe-winterfell-slh-dsa-image-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-validator-set-epoch-2");
        bytes32 envelopeHash = keccak256("slh-dsa-emergency-envelope-epoch-2");

        (ProofSchemeRouter router,, WinterfellAttestationBridgeVerifier bridgeVerifier) =
            _deployRealPqStarkVerifierStack(pinnedImageId);

        // Desabilitado por padrão antes da ativação via governança com timelock.
        require(!governance.slhDsaStarkVerificationEnabled(), "SLH-DSA STARK verification must default to disabled");
        require(address(governance.slhDsaVerifier()) == address(0), "slhDsaVerifier must default to zero address");

        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "Emergency I-WG-06 validator set rotation via SLH-DSA quorum", 1 days
        );

        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot, INITIAL_EPOCH, 2, proposalId, emergencyValSet, 5, 3, 4, envelopeHash
        );
        bytes memory preActivationProof =
            _buildSignedPqStarkEnvelope(bridgeVerifier, pinnedImageId, slhDsaVKey, keccak256(pv), envelopeHash);

        vm.expectRevert(Governance.SlhDsaEmergencyVerificationDisabled.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, preActivationProof);

        // Ativa o fallback constitucional via proposta com timelock apontando para ProofSchemeRouter real.
        _configureSlhDsaFallbackViaGovernance(router, slhDsaQuorumRoot, slhDsaVKey, true);

        bytes memory proof =
            _buildSignedPqStarkEnvelope(bridgeVerifier, pinnedImageId, slhDsaVKey, keccak256(pv), envelopeHash);

        // Rejeita prova forjada ou quorumRoot divergente.
        bytes memory forgedProof = abi.encodePacked(pinnedImageId, bytes16(0), keccak256("forged-slh-dsa-envelope"));
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, forgedProof);

        bytes memory wrongRootPv = _encodeSlhDsaEmergencyPublicValues(
            keccak256("attacker-slh-dsa-root"), INITIAL_EPOCH, 2, proposalId, emergencyValSet, 5, 3, 4, envelopeHash
        );
        vm.expectRevert(Governance.SlhDsaQuorumRootMismatch.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, wrongRootPv, proof);

        // Ratificação válida preserva timelock obrigatório.
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proof);

        (,,, Governance.Status status,,,,,,,,,) = governance.proposals(proposalId);
        require(status == Governance.Status.Passed, "emergency proposal must pass");
        require(governance.epoch() == INITIAL_EPOCH, "epoch must not change before timelock");
        require(governance.pendingEmergencyProposalId() == proposalId, "pendingEmergencyProposalId must be tracked");

        vm.expectRevert(Governance.TimelockNotElapsed.selector);
        governance.executeEmergencySlhDsaRotation(proposalId);

        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(proposalId);

        require(governance.epoch() == 2, "epoch must advance to 2");
        require(governance.validatorSetHash() == emergencyValSet, "validatorSetHash must rotate to emergency set");
        require(governance.totalValidatorWeight() == 5, "totalValidatorWeight must update");
        require(governance.consumedEmergencyEnvelopeHashes(envelopeHash), "envelope hash must be marked consumed");
        require(governance.consumedEmergencyRotationEpochs(2), "rotation epoch must be marked consumed");
        require(
            governance.pendingEmergencyProposalId() == bytes32(0),
            "pendingEmergencyProposalId must clear after execution"
        );
    }

    function testBftCannotRatifyOrVetoEmergencySlhDsaRotation() public {
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-bft-blocked");
        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "Emergency rotation protected from BFT quorum", 1 days
        );

        // Quórum BFT comprometido não pode aprovar proposta EmergencySlhDsaRotation.
        bytes memory approvePv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, proposalId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory approveProof = _makeGroth16Proof(bftVKey, approvePv);
        vm.expectRevert(Governance.InvalidEmergencyProposalKind.selector);
        governance.ratifyWithProof(proposalId, approvePv, approveProof);

        // Quórum BFT comprometido também não pode vetar (approve = false) a proposta emergencial.
        bytes memory vetoPv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, proposalId, 2, false, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory vetoProof = _makeGroth16Proof(bftVKey, vetoPv);
        vm.expectRevert(Governance.InvalidEmergencyProposalKind.selector);
        governance.ratifyWithProof(proposalId, vetoPv, vetoProof);

        (,,, Governance.Status status,, uint64 eta,,,,,,,) = governance.proposals(proposalId);
        require(status == Governance.Status.Pending, "emergency proposal must remain Pending");
        require(eta == 0, "emergency proposal eta must remain 0");
    }

    function testBftCannotBypassEmergencyTimelockWithZeroEta() public {
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-zero-eta");
        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "Emergency rotation zero-eta bypass check", 1 days
        );

        // Tentativa de aprovação via ratifyWithProof (que deixaria eta = 0) reverte.
        bytes memory approvePv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, proposalId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory approveProof = _makeGroth16Proof(bftVKey, approvePv);
        vm.expectRevert(Governance.InvalidEmergencyProposalKind.selector);
        governance.ratifyWithProof(proposalId, approvePv, approveProof);

        // Execução direta antes de ratificação reverte com ProposalNotPassed.
        vm.expectRevert(Governance.ProposalNotPassed.selector);
        governance.executeEmergencySlhDsaRotation(proposalId);

        // Defesa em profundidade: mesmo que status fosse forçado para Passed com eta = 0,
        // executeEmergencySlhDsaRotation exige p.eta > 0 e reverte com TimelockNotElapsed.
        bytes32 baseSlot = keccak256(abi.encode(proposalId, uint256(11)));
        bytes32 metaSlot = bytes32(uint256(baseSlot) + 2);
        bytes32 packed = vm.load(address(governance), metaSlot);
        require(((uint256(packed) >> 8) & 0xff) == uint256(Governance.Status.Pending), "unexpected status slot layout");
        // Altera apenas o byte de status (offset 8 bits) para Status.Passed (1), preservando eta = 0.
        bytes32 forgedPassedZeroEta = bytes32((uint256(packed) & ~(uint256(0xff) << 8)) | (uint256(1) << 8));
        vm.store(address(governance), metaSlot, forgedPassedZeroEta);

        (,,, Governance.Status forgedStatus,, uint64 forgedEta,,,,,,,) = governance.proposals(proposalId);
        require(forgedStatus == Governance.Status.Passed, "forged status must be Passed");
        require(forgedEta == 0, "forged eta must be 0");

        vm.expectRevert(Governance.TimelockNotElapsed.selector);
        governance.executeEmergencySlhDsaRotation(proposalId);
    }

    function testEpochTransitionBlockedWhileEmergencyRotationPendingTimelock() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-quorum-root-race");
        bytes32 slhDsaVKey = _vkey("arkhe-slh-dsa-race-v1");
        bytes32 pinnedImageId = keccak256("arkhe-winterfell-slh-dsa-race-image-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-race-epoch-2");
        bytes32 envelopeHash = keccak256("slh-dsa-envelope-race-epoch-2");

        (ProofSchemeRouter router,, WinterfellAttestationBridgeVerifier bridgeVerifier) =
            _deployRealPqStarkVerifierStack(pinnedImageId);
        _configureSlhDsaFallbackViaGovernance(router, slhDsaQuorumRoot, slhDsaVKey, true);

        // 1. Cria e ratifica proposta emergencial SLH-DSA (entra em timelock pendente).
        bytes32 emergencyId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "Emergency rotation entering timelock window", 1 days
        );
        bytes memory emergencyPv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot, INITIAL_EPOCH, 2, emergencyId, emergencyValSet, 5, 3, 4, envelopeHash
        );
        bytes memory emergencyProof = _buildSignedPqStarkEnvelope(
            bridgeVerifier, pinnedImageId, slhDsaVKey, keccak256(emergencyPv), envelopeHash
        );
        governance.ratifyEmergencySlhDsaRotation(emergencyId, emergencyPv, emergencyProof);
        require(governance.pendingEmergencyProposalId() == emergencyId, "pending emergency proposal must be recorded");

        // 2. Quórum BFT comprometido tenta avançar EpochTransition durante o timelock emergencial -> bloqueado.
        bytes32 attackerValSet = keccak256("attacker-bft-valset-epoch-2");
        bytes32 transitionId =
            governance.createEpochTransitionProposal(attackerValSet, 2, 4, "BFT race attempt during timelock", 1 days);
        bytes memory transitionPv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, transitionId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory transitionProof = _makeGroth16Proof(bftVKey, transitionPv);

        vm.expectRevert(Governance.EmergencyRotationPendingTimelock.selector);
        governance.ratifyWithProof(transitionId, transitionPv, transitionProof);
        require(governance.epoch() == INITIAL_EPOCH, "epoch must not advance during emergency timelock");

        // 3. Após o timelock, a rotação emergencial executa normalmente e libera a trava.
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(emergencyId);
        require(governance.epoch() == 2, "emergency rotation must advance epoch to 2");
        require(governance.validatorSetHash() == emergencyValSet, "validatorSetHash must match emergency set");
        require(governance.pendingEmergencyProposalId() == bytes32(0), "emergency lock must clear after execution");

        // 4. Depois da execução emergencial, uma EpochTransition normal para a época 3 volta a ser aceita.
        bytes32 nextNormalValSet = keccak256("normal-valset-epoch-3");
        bytes32 nextTransitionId =
            governance.createEpochTransitionProposal(nextNormalValSet, 3, 7, "Normal epoch 3 transition", 1 days);
        bytes memory nextPv = _encodeBftPublicValues(emergencyValSet, 2, nextTransitionId, 1, true, 4, 5);
        bytes memory nextProof = _makeGroth16Proof(bftVKey, nextPv);
        governance.ratifyWithProof(nextTransitionId, nextPv, nextProof);
        require(governance.epoch() == 3, "normal epoch transition must succeed after emergency execution");
    }

    function testEmergencyRotationUsesPluggableProofSchemeVerifierNotBn254() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-pluggable-root");
        bytes32 slhDsaVKey = _vkey("arkhe-slh-dsa-pluggable-v1");
        bytes32 pinnedImageId = keccak256("arkhe-winterfell-slh-dsa-pluggable-image-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-pluggable");
        bytes32 envelopeHash = keccak256("slh-dsa-envelope-pluggable");

        // Tentar habilitar fallback sem verificador plugável válido (address(0)) falha em modo fail-closed.
        bytes memory badCfgData = abi.encodeCall(
            Governance.configureSlhDsaEmergencyFallback,
            (IProofSchemeVerifier(address(0)), slhDsaQuorumRoot, slhDsaVKey, true)
        );
        bytes32 badCfgId = governance.createActionProposal(
            keccak256("bad-slh-config-zero-verifier"),
            "Reject zero slhDsaVerifier on enable",
            1 days,
            address(governance),
            badCfgData
        );
        bytes memory badCfgPv =
            _encodeBftPublicValues(genesisValidatorSetHash, INITIAL_EPOCH, badCfgId, 1, true, 3, INITIAL_TOTAL_WEIGHT);
        governance.ratifyWithProof(badCfgId, badCfgPv, _makeGroth16Proof(bftVKey, badCfgPv));
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        vm.expectRevert(Governance.ExecutionFailed.selector);
        governance.executeProposal(badCfgId);
        require(!governance.slhDsaStarkVerificationEnabled(), "fallback must remain disabled");

        // Configura verificador plugável real (ProofSchemeRouter -> PqStarkVerifierAdapter -> WinterfellAttestationBridgeVerifier).
        (ProofSchemeRouter router,, WinterfellAttestationBridgeVerifier bridgeVerifier) =
            _deployRealPqStarkVerifierStack(pinnedImageId);
        _configureSlhDsaFallbackViaGovernance(router, slhDsaQuorumRoot, slhDsaVKey, true);
        require(
            address(governance.slhDsaVerifier()) == address(router),
            "slhDsaVerifier must point to configured IProofSchemeVerifier"
        );
        require(
            address(governance.slhDsaVerifier()) != address(governance.verifier()),
            "slhDsaVerifier must be decoupled from immutable BN254 verifier"
        );

        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "Emergency rotation verified via pluggable IProofSchemeVerifier", 1 days
        );
        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot, INITIAL_EPOCH, 2, proposalId, emergencyValSet, 5, 3, 4, envelopeHash
        );

        // Uma prova Groth16 BN254 válida para o verifier BN254 deve ser REJEITADA pelo slhDsaVerifier PQ-STARK.
        bytes memory bn254Proof = _makeGroth16Proof(slhDsaVKey, pv);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, bn254Proof);

        // Um envelope PQ-STARK atestado por quórum EIP-712 é aceito exclusivamente pelo slhDsaVerifier real.
        bytes memory pqStarkEnvelope =
            _buildSignedPqStarkEnvelope(bridgeVerifier, pinnedImageId, slhDsaVKey, keccak256(pv), envelopeHash);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, pqStarkEnvelope);

        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(proposalId);
        require(governance.epoch() == 2, "epoch must advance after pluggable verification and timelock");
    }

    /// @notice Teste de integração ponta a ponta: integra `Governance` real -> `ProofSchemeRouter` real ->
    ///         `PqStarkVerifierAdapter` real -> `WinterfellAttestationBridgeVerifier` real com quórum EIP-712,
    ///         validando rejeição fail-closed para `envelopeHash` adulterado, `pinnedImageId` divergente e
    ///         `publicValuesHash` adulterado.
    function testEmergencyRotationVerifiesAgainstWinterfellAttestationBridgeAndPqStarkAdapter() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-e2e-quorum-root-v1");
        bytes32 slhDsaVKey = _vkey("arkhe-slh-dsa-e2e-program-v1");
        bytes32 pinnedImageId = keccak256("arkhe-winterfell-e2e-image-id-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-e2e-epoch-2");
        bytes32 envelopeHash = keccak256("arkhe-slh-dsa-e2e-envelope-hash");

        require(
            governance.PROOF_SCHEME_PQ_STARK_HASH() == ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH,
            "PROOF_SCHEME_PQ_STARK_HASH exportado deve coincidir com ReasonCodes"
        );

        (
            ProofSchemeRouter router,
            PqStarkVerifierAdapter pqAdapter,
            WinterfellAttestationBridgeVerifier bridgeVerifier
        ) = _deployRealPqStarkVerifierStack(pinnedImageId);
        require(pqAdapter.externalVerifier() == address(bridgeVerifier), "adapter deve delegar ao bridge real");
        require(
            router.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) == address(pqAdapter),
            "router deve despachar PROOF_SCHEME_PQ_STARK_HASH ao PqStarkVerifierAdapter"
        );

        _configureSlhDsaFallbackViaGovernance(router, slhDsaQuorumRoot, slhDsaVKey, true);

        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "End-to-end PQ-STARK emergency rotation via Winterfell bridge", 1 days
        );
        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot, INITIAL_EPOCH, 2, proposalId, emergencyValSet, 5, 3, 4, envelopeHash
        );

        // 1. Rejeita prova com `envelopeHash` adulterado em relação ao envelope atestado.
        bytes32 tamperedEnvelopeHash = keccak256("arkhe-slh-dsa-e2e-tampered-envelope");
        bytes memory proofForTamperedEnvelope =
            _buildSignedPqStarkEnvelope(bridgeVerifier, pinnedImageId, slhDsaVKey, keccak256(pv), tamperedEnvelopeHash);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proofForTamperedEnvelope);

        // 2. Rejeita prova com `pinnedImageId` divergente no cabeçalho Winterfell.
        bytes32 wrongImageId = keccak256("arkhe-winterfell-wrong-image-id");
        bytes memory proofWithWrongImageId =
            _buildSignedPqStarkEnvelope(bridgeVerifier, wrongImageId, slhDsaVKey, keccak256(pv), envelopeHash);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proofWithWrongImageId);

        // 3. Rejeita prova quando `publicValuesHash` diverge dos `publicValues` submetidos.
        bytes memory alteredPv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot, INITIAL_EPOCH, 2, proposalId, emergencyValSet, 5, 4, 4, envelopeHash
        );
        bytes memory proofForOriginalPv =
            _buildSignedPqStarkEnvelope(bridgeVerifier, pinnedImageId, slhDsaVKey, keccak256(pv), envelopeHash);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, alteredPv, proofForOriginalPv);

        // 4. Aceita a prova válida verificada por ProofSchemeRouter -> PqStarkVerifierAdapter -> WinterfellAttestationBridgeVerifier.
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proofForOriginalPv);
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(proposalId);

        require(governance.epoch() == 2, "epoch deve avancar para 2 apos verificacao PQ-STARK real");
        require(governance.validatorSetHash() == emergencyValSet, "validatorSetHash deve atualizar");
    }

    /// @notice Garante que uma prova PQ-STARK válida gerada para um `programVKey` divergente é rejeitada
    ///         em modo fail-closed com `InvalidProof()`.
    function testEmergencyRotationRejectsProofFromMismatchedProgramVKey() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-vkey-mismatch-root");
        bytes32 configuredProgramVKey = _vkey("arkhe-slh-dsa-configured-program-v1");
        bytes32 mismatchedProgramVKey = _vkey("arkhe-slh-dsa-mismatched-program-v2");
        bytes32 pinnedImageId = keccak256("arkhe-winterfell-vkey-mismatch-image-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-vkey-mismatch");
        bytes32 envelopeHash = keccak256("arkhe-slh-dsa-vkey-mismatch-envelope");

        (ProofSchemeRouter router,, WinterfellAttestationBridgeVerifier bridgeVerifier) =
            _deployRealPqStarkVerifierStack(pinnedImageId);
        _configureSlhDsaFallbackViaGovernance(router, slhDsaQuorumRoot, configuredProgramVKey, true);

        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet, 2, 5, "Reject proof bound to mismatched programVKey", 1 days
        );
        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot, INITIAL_EPOCH, 2, proposalId, emergencyValSet, 5, 3, 4, envelopeHash
        );

        // Prova EIP-712 válida mas vinculada a outro `programVKey` deve reverter com InvalidProof().
        bytes memory mismatchedVKeyProof = _buildSignedPqStarkEnvelope(
            bridgeVerifier, pinnedImageId, mismatchedProgramVKey, keccak256(pv), envelopeHash
        );
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, mismatchedVKeyProof);

        // Prova vinculada ao `slhDsaEmergencyProgramVKey` configurado é aceita normalmente.
        bytes memory validProof = _buildSignedPqStarkEnvelope(
            bridgeVerifier, pinnedImageId, configuredProgramVKey, keccak256(pv), envelopeHash
        );
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, validProof);
        (,,, Governance.Status status,,,,,,,,,) = governance.proposals(proposalId);
        require(status == Governance.Status.Passed, "proposta deve passar com programVKey correspondente");
    }

    function testObsoleteRotateEmergencyAuthorityWithSlhDsaStarkSelectorRemoved() public view {
        (bool ok, bytes memory ret) = address(governance)
            .staticcall(
                abi.encodeWithSignature(
                    "rotateEmergencyAuthorityWithSlhDsaStark(bytes32,uint64,uint256,bytes,bytes)",
                    keccak256("next-valset"),
                    INITIAL_EPOCH + 1,
                    INITIAL_TOTAL_WEIGHT,
                    "",
                    ""
                )
            );
        require(!ok, "obsolete selector must not succeed");
        require(ret.length == 0, "obsolete stub selector and custom error must not exist on Governance");
    }

    function testEmergencySlhDsaCommitmentRequiresRatifiedTimelock() public {
        bytes32 slhRoot = keccak256("arkhe-slh-dsa-sha2-128s-quorum-root-phase1");

        // Direct external call without ratified timelocked self-governance must revert.
        vm.expectRevert(Governance.OnlySelf.selector);
        governance.setEmergencySlhDsaQuorumRoot(slhRoot);

        bytes memory callData = abi.encodeCall(Governance.setEmergencySlhDsaQuorumRoot, (slhRoot));
        bytes32 actionId = governance.createActionProposal(
            keccak256("anchor-slh-dsa-quorum-root-phase1"),
            "Anchor Phase 1 SLH-DSA-SHA2-128s emergency quorum root commitment",
            1 days,
            address(governance),
            callData
        );

        // Cannot execute before BFT ratification.
        vm.expectRevert(Governance.ProposalNotPassed.selector);
        governance.executeProposal(actionId);

        bytes memory pv =
            _encodeBftPublicValues(genesisValidatorSetHash, INITIAL_EPOCH, actionId, 1, true, 3, INITIAL_TOTAL_WEIGHT);
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);
        governance.ratifyWithProof(actionId, pv, proof);

        // Cannot execute before mandatory timelock elapses.
        vm.expectRevert(Governance.TimelockNotElapsed.selector);
        governance.executeProposal(actionId);

        // Advance past timelock delay and execute; slhDsaQuorumRoot must update.
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeProposal(actionId);
        require(governance.slhDsaQuorumRoot() == slhRoot, "slhDsaQuorumRoot must be anchored");

        // Zero root commitment must still revert even via ratified timelocked proposal.
        bytes memory zeroCallData = abi.encodeCall(Governance.setEmergencySlhDsaQuorumRoot, (bytes32(0)));
        bytes32 zeroActionId = governance.createActionProposal(
            keccak256("anchor-zero-slh-dsa-root"),
            "Reject zero SLH-DSA commitment",
            1 days,
            address(governance),
            zeroCallData
        );
        bytes memory zeroPv = _encodeBftPublicValues(
            genesisValidatorSetHash, INITIAL_EPOCH, zeroActionId, 1, true, 3, INITIAL_TOTAL_WEIGHT
        );
        bytes memory zeroProof = _makeGroth16Proof(bftVKey, zeroPv);
        governance.ratifyWithProof(zeroActionId, zeroPv, zeroProof);
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        vm.expectRevert(Governance.ExecutionFailed.selector);
        governance.executeProposal(zeroActionId);
        require(governance.slhDsaQuorumRoot() == slhRoot, "slhDsaQuorumRoot must remain unchanged");
    }
}
