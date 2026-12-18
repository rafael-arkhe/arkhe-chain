// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {ArkheZkVerifier} from "../ArkheZkVerifier.sol";
import {ArkheZkVerifierAdapter} from "../ArkheZkVerifierAdapter.sol";
import {Governance} from "../Governance.sol";
import {SlhDsaStarkVerifier} from "../SlhDsaStarkVerifier.sol";
import {IProofSchemeVerifier} from "@agievm/IProofSchemeVerifier.sol";
import {SlhDsaStarkTestProver} from "./SlhDsaStarkTestProver.sol";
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
    ArkheZkVerifierAdapter internal bftAdapter;
    SlhDsaStarkVerifier internal slhDsaStarkVerifier;
    Governance internal governance;

    bytes32 internal bftVKey;
    bytes32 internal slhDsaVKey;
    bytes32 internal genesisValidatorSetHash = keccak256("openclaw-validator-set-epoch-1");
    uint64 internal constant INITIAL_EPOCH = 1;
    uint256 internal constant INITIAL_TOTAL_WEIGHT = 4; // 3f+1 with f=1, quorum > 2/3 => 3
    uint256 internal constant TIMELOCK_DELAY = 2 hours;

    uint32 internal constant STARK_TRACE_LEN = 16;
    uint32 internal constant STARK_BLOWUP = 16;
    uint8 internal constant STARK_FRI_LAYERS = 5;
    uint8 internal constant STARK_NUM_QUERIES = 32; // 32 * (log2(16) - 1) = 96 bits

    function setUp() public {
        bftVKey = _vkey("openclaw-bft-quorum-v1");
        slhDsaVKey = _vkey("arkhe-slh-dsa-emergency-stark-v1");
        verifier = new ArkheZkVerifier(address(this), _testVerifyingKey());
        bftAdapter = new ArkheZkVerifierAdapter(
            verifier,
            keccak256("PROOF_SCHEME_BN254_GROTH16")
        );
        governance = new Governance(
            bftAdapter,
            keccak256("PROOF_SCHEME_BN254_GROTH16"),
            bftVKey,
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            INITIAL_TOTAL_WEIGHT,
            TIMELOCK_DELAY
        );
        slhDsaStarkVerifier = new SlhDsaStarkVerifier(
            address(governance),
            slhDsaVKey,
            STARK_TRACE_LEN,
            STARK_BLOWUP,
            STARK_FRI_LAYERS,
            STARK_NUM_QUERIES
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
        bytes32 proposalId = governance.createProposal(
            keccak256("upgrade-model-policy"),
            "Approve OpenCLAW policy update",
            1 days
        );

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
        bytes32 proposalId = governance.createProposal(
            keccak256("forged-proposal"),
            "Forged proof test",
            1 days
        );

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            proposalId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        // Proof generated for wrong vkey
        bytes memory forgedProof = _makeGroth16Proof(_vkey("wrong-vkey"), pv);

        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyWithProof(proposalId, pv, forgedProof);
    }

    function testRejectsWrongValidatorSetHash() public {
        bytes32 proposalId = governance.createProposal(
            keccak256("wrong-valset"),
            "Wrong validator set hash",
            1 days
        );

        bytes memory pv = _encodeBftPublicValues(
            keccak256("attacker-validator-set"),
            INITIAL_EPOCH,
            proposalId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        vm.expectRevert(Governance.ValidatorSetHashMismatch.selector);
        governance.ratifyWithProof(proposalId, pv, proof);
    }

    function testRejectsStaleEpoch() public {
        bytes32 proposalId = governance.createProposal(
            keccak256("stale-epoch"),
            "Stale epoch test",
            1 days
        );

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
        bytes32 proposalId = governance.createProposal(
            keccak256("low-quorum"),
            "Below 2/3 quorum test",
            1 days
        );

        // 2 out of 4 is 50% (<= 2/3)
        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            proposalId,
            1,
            true,
            2,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        vm.expectRevert(Governance.InsufficientBftQuorum.selector);
        governance.ratifyWithProof(proposalId, pv, proof);
    }

    function testEpochTransitionUpdatesValidatorSetAndBlocksStaleEpoch() public {
        bytes32 nextValSet = keccak256("openclaw-validator-set-epoch-2");
        bytes32 transitionId = governance.createEpochTransitionProposal(
            nextValSet,
            2,
            7,
            "Rotate committee to epoch 2",
            1 days
        );

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            transitionId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);
        governance.ratifyWithProof(transitionId, pv, proof);

        require(governance.epoch() == 2, "epoch must advance to 2");
        require(governance.validatorSetHash() == nextValSet, "validatorSetHash must update");
        require(governance.totalValidatorWeight() == 7, "totalValidatorWeight must update");

        // Subsequent proposal cannot be ratified with old epoch 1
        bytes32 nextProp = governance.createProposal(keccak256("post-rotation"), "Epoch 2 prop", 1 days);
        bytes memory stalePv = _encodeBftPublicValues(
            nextValSet,
            1,
            nextProp,
            1,
            true,
            5,
            7
        );
        bytes memory staleProof = _makeGroth16Proof(bftVKey, stalePv);
        vm.expectRevert(Governance.StaleOrInvalidEpoch.selector);
        governance.ratifyWithProof(nextProp, stalePv, staleProof);
    }

    function testTimelockedActionProposalExecution() public {
        TargetMock target = new TargetMock(address(governance));
        bytes memory callData = abi.encodeCall(TargetMock.setValue, (777));

        bytes32 actionId = governance.createActionProposal(
            keccak256("set-value-777"),
            "Set target value to 777",
            1 days,
            address(target),
            callData
        );

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            actionId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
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
        bytes32 quorumRoot,
        bytes32 programVKey,
        bytes32 proofSchemeId,
        IProofSchemeVerifier starkVerifier,
        bool enableStark
    ) internal {
        bytes memory cfgCallData = abi.encodeCall(
            Governance.configureSlhDsaEmergencyFallback,
            (quorumRoot, programVKey, proofSchemeId, starkVerifier, enableStark)
        );
        bytes32 cfgId = governance.createActionProposal(
            keccak256(abi.encode("configure-slh-dsa-emergency-fallback", quorumRoot, proofSchemeId)),
            "Configure SLH-DSA emergency fallback (I-WG-06)",
            1 days,
            address(governance),
            cfgCallData
        );
        bytes memory pv = _encodeBftPublicValues(
            governance.validatorSetHash(),
            governance.epoch(),
            cfgId,
            1,
            true,
            3,
            governance.totalValidatorWeight()
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);
        governance.ratifyWithProof(cfgId, pv, proof);
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeProposal(cfgId);
    }

    function _makeSlhDsaStarkProof(
        bytes32 programVKey,
        bytes32 quorumRoot,
        uint64 currentEp,
        uint64 rotEp,
        bytes32 proposalId,
        bytes32 nextValSet,
        uint256 nextWeight,
        uint256 signedWeight,
        uint256 totalSlhWeight,
        bytes32 envHash,
        uint256[] memory weightDeltas
    ) internal view returns (bytes memory) {
        bytes32[] memory publicInputs = new bytes32[](7);
        publicInputs[0] = programVKey;
        publicInputs[1] = quorumRoot;
        publicInputs[2] = envHash;
        publicInputs[3] = keccak256(
            abi.encode(block.chainid, address(governance), currentEp, rotEp, proposalId)
        );
        publicInputs[4] = keccak256(abi.encode(nextValSet, nextWeight));
        publicInputs[5] = bytes32(signedWeight);
        publicInputs[6] = bytes32(totalSlhWeight);

        return SlhDsaStarkTestProver.prove(
            publicInputs,
            weightDeltas,
            STARK_TRACE_LEN,
            STARK_BLOWUP,
            STARK_FRI_LAYERS,
            STARK_NUM_QUERIES
        );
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

    function testRatifyEmergencySlhDsaRotationWithValidProof() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-128s-quorum-root-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-validator-set-epoch-2");
        bytes32 envelopeHash = keccak256("slh-dsa-emergency-envelope-epoch-2");

        // Desabilitado por padrão antes da ativação via governança com timelock.
        require(
            !governance.slhDsaStarkVerificationEnabled(),
            "SLH-DSA STARK verification must default to disabled"
        );

        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet,
            2,
            5,
            "Emergency I-WG-06 validator set rotation via SLH-DSA quorum",
            1 days
        );

        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            proposalId,
            emergencyValSet,
            5,
            3,
            4,
            envelopeHash
        );
        uint256[] memory deltas = new uint256[](3);
        deltas[0] = 1;
        deltas[1] = 1;
        deltas[2] = 1;
        bytes memory proof = _makeSlhDsaStarkProof(
            slhDsaVKey,
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            proposalId,
            emergencyValSet,
            5,
            3,
            4,
            envelopeHash,
            deltas
        );

        vm.expectRevert(Governance.SlhDsaEmergencyVerificationDisabled.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proof);

        // Ativa o fallback constitucional via proposta com timelock usando o verificador PQ-STARK.
        _configureSlhDsaFallbackViaGovernance(
            slhDsaQuorumRoot,
            slhDsaVKey,
            governance.PROOF_SCHEME_PQ_STARK_SLH_DSA_128S(),
            slhDsaStarkVerifier,
            true
        );

        // Rejeita prova forjada (stub ou vkey divergente) e quorumRoot divergente.
        bytes memory stubProof = abi.encode(keccak256(pv));
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, stubProof);

        bytes memory wrongRootPv = _encodeSlhDsaEmergencyPublicValues(
            keccak256("attacker-slh-dsa-root"),
            INITIAL_EPOCH,
            2,
            proposalId,
            emergencyValSet,
            5,
            3,
            4,
            envelopeHash
        );
        vm.expectRevert(Governance.SlhDsaQuorumRootMismatch.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, wrongRootPv, proof);

        // Ratificação válida preserva timelock obrigatório.
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proof);

        (,,, Governance.Status status,,,,,,,,,) = governance.proposals(proposalId);
        require(status == Governance.Status.Passed, "emergency proposal must pass");
        require(governance.epoch() == INITIAL_EPOCH, "epoch must not change before timelock");

        vm.expectRevert(Governance.TimelockNotElapsed.selector);
        governance.executeEmergencySlhDsaRotation(proposalId);

        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(proposalId);

        require(governance.epoch() == 2, "epoch must advance to 2");
        require(
            governance.validatorSetHash() == emergencyValSet,
            "validatorSetHash must rotate to emergency set"
        );
        require(governance.totalValidatorWeight() == 5, "totalValidatorWeight must update");
        require(
            governance.consumedEmergencyEnvelopeHashes(envelopeHash),
            "envelope hash must be marked consumed"
        );
        require(
            governance.consumedEmergencyRotationEpochs(2),
            "rotation epoch must be marked consumed"
        );
        require(
            governance.pendingEmergencyRotationId() == bytes32(0),
            "pendingEmergencyRotationId must clear after execution"
        );
    }

    function testBftCannotRatifyOrVetoEmergencySlhDsaRotation() public {
        bytes32 emergencyValSet = keccak256("arkhe-emergency-validator-set-no-bft-bypass");
        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet,
            2,
            5,
            "Emergency I-WG-06 rotation protected against BFT bypass and veto",
            1 days
        );

        // Tentativa de bypass (approve = true) via ratifyWithProof deve reverter.
        bytes memory approvePv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            proposalId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory approveProof = _makeGroth16Proof(bftVKey, approvePv);
        vm.expectRevert(Governance.InvalidEmergencyProposalKind.selector);
        governance.ratifyWithProof(proposalId, approvePv, approveProof);

        // Tentativa de veto BFT (approve = false) via ratifyWithProof deve reverter.
        bytes memory vetoPv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            proposalId,
            2,
            false,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory vetoProof = _makeGroth16Proof(bftVKey, vetoPv);
        vm.expectRevert(Governance.InvalidEmergencyProposalKind.selector);
        governance.ratifyWithProof(proposalId, vetoPv, vetoProof);

        // Proposta permanece Pending com eta == 0 e não pode ser executada.
        (,,, Governance.Status status,, uint64 eta,,,,,,,) = governance.proposals(proposalId);
        require(status == Governance.Status.Pending, "emergency proposal must remain pending");
        require(eta == 0, "eta must remain 0");
        vm.expectRevert(Governance.ProposalNotPassed.selector);
        governance.executeEmergencySlhDsaRotation(proposalId);
    }

    function testEpochTransitionBlockedWhileEmergencyRotationPendingTimelock() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-quorum-root-race-guard");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-epoch-2");
        bytes32 bftValSet = keccak256("arkhe-compromised-bft-valset-epoch-2");
        bytes32 envelopeHash = keccak256("slh-dsa-envelope-race-guard");

        _configureSlhDsaFallbackViaGovernance(
            slhDsaQuorumRoot,
            slhDsaVKey,
            governance.PROOF_SCHEME_PQ_STARK_SLH_DSA_128S(),
            slhDsaStarkVerifier,
            true
        );

        bytes32 emergencyId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet,
            2,
            5,
            "Emergency rotation with timelock lock",
            1 days
        );
        bytes32 raceTransitionId = governance.createEpochTransitionProposal(
            bftValSet,
            2,
            4,
            "Compromised BFT EpochTransition race attempt",
            1 days
        );

        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            emergencyId,
            emergencyValSet,
            5,
            3,
            4,
            envelopeHash
        );
        uint256[] memory deltas = new uint256[](3);
        deltas[0] = 1;
        deltas[1] = 1;
        deltas[2] = 1;
        bytes memory starkProof = _makeSlhDsaStarkProof(
            slhDsaVKey,
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            emergencyId,
            emergencyValSet,
            5,
            3,
            4,
            envelopeHash,
            deltas
        );
        governance.ratifyEmergencySlhDsaRotation(emergencyId, pv, starkProof);
        require(
            governance.pendingEmergencyRotationId() == emergencyId,
            "pending emergency rotation lock must be active"
        );

        // Durante o timelock emergencial, EpochTransition BFT deve ser bloqueado.
        bytes memory bftPv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            raceTransitionId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory bftProof = _makeGroth16Proof(bftVKey, bftPv);
        vm.expectRevert(Governance.EmergencyRotationPendingTimelock.selector);
        governance.ratifyWithProof(raceTransitionId, bftPv, bftProof);

        // Após o timelock, a rotação emergencial executa e libera a trava.
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(emergencyId);
        require(governance.epoch() == 2, "epoch must advance via emergency rotation");
        require(
            governance.validatorSetHash() == emergencyValSet,
            "validatorSetHash must match emergency set"
        );
        require(
            governance.pendingEmergencyRotationId() == bytes32(0),
            "emergency lock must be released after execution"
        );
    }

    function testEmergencySlhDsaStarkProofVerifiesValidQuorumAndRejectsTamperedEnvelope() public {
        // Verifica piso mínimo de solidez FRI (>= 96 bits) no construtor do verificador STARK.
        require(
            slhDsaStarkVerifier.friSecurityBits() >= 96,
            "SLH-DSA STARK verifier must enforce >= 96-bit FRI security"
        );
        vm.expectRevert(SlhDsaStarkVerifier.InvalidStarkParameters.selector);
        new SlhDsaStarkVerifier(address(governance), slhDsaVKey, 16, 16, 5, 16);

        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-quorum-root-stark-v1");
        bytes32 emergencyValSet = keccak256("arkhe-emergency-valset-stark-epoch-2");
        bytes32 envelopeHash = keccak256("slh-dsa-valid-envelope-epoch-2");

        _configureSlhDsaFallbackViaGovernance(
            slhDsaQuorumRoot,
            slhDsaVKey,
            governance.PROOF_SCHEME_PQ_STARK_SLH_DSA_128S(),
            slhDsaStarkVerifier,
            true
        );

        bytes32 proposalId = governance.createEmergencySlhDsaRotationProposal(
            emergencyValSet,
            2,
            7,
            "PQ-STARK SLH-DSA-SHA2-128s verified emergency rotation",
            1 days
        );

        bytes memory pv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            proposalId,
            emergencyValSet,
            7,
            5,
            7,
            envelopeHash
        );
        uint256[] memory deltas = new uint256[](4);
        deltas[0] = 2;
        deltas[1] = 1;
        deltas[2] = 1;
        deltas[3] = 1;
        bytes memory validStarkProof = _makeSlhDsaStarkProof(
            slhDsaVKey,
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            proposalId,
            emergencyValSet,
            7,
            5,
            7,
            envelopeHash,
            deltas
        );

        // 1. Envelope adulterado (outro envelopeHash) com a mesma prova STARK deve ser rejeitado.
        bytes memory tamperedEnvPv = _encodeSlhDsaEmergencyPublicValues(
            slhDsaQuorumRoot,
            INITIAL_EPOCH,
            2,
            proposalId,
            emergencyValSet,
            7,
            5,
            7,
            keccak256("slh-dsa-tampered-envelope")
        );
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, tamperedEnvPv, validStarkProof);

        // 2. Prova STARK com OOD adulterado deve ser rejeitada.
        SlhDsaStarkVerifier.SlhDsaStarkProof memory decoded =
            slhDsaStarkVerifier.decodeProof(validStarkProof);
        decoded.oodCompZ = (decoded.oodCompZ + 1) % slhDsaStarkVerifier.STARK_P();
        bytes memory tamperedOodProof = abi.encode(decoded);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, tamperedOodProof);

        // 3. Stub baseado em hash (ex.: blake3/keccak256) deve ser categoricamente rejeitado.
        bytes memory hashStubProof = abi.encodePacked(keccak256(pv), slhDsaVKey);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, hashStubProof);

        // 4. Prova PQ-STARK válida ratifica sob orçamento de gás e executa após timelock.
        uint256 gasBefore = gasleft();
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, validStarkProof);
        uint256 gasUsed = gasBefore - gasleft();
        require(gasUsed < 10_000_000, "PQ-STARK verification gas must stay within block budget");

        vm.warp(block.timestamp + TIMELOCK_DELAY);
        governance.executeEmergencySlhDsaRotation(proposalId);
        require(governance.epoch() == 2, "epoch must advance after PQ-STARK emergency rotation");
        require(
            governance.validatorSetHash() == emergencyValSet,
            "validatorSetHash must rotate after PQ-STARK verification"
        );
    }

    function testEmergencyRotationRejectsBn254Scheme() public {
        bytes32 slhDsaQuorumRoot = keccak256("arkhe-slh-dsa-quorum-root-no-bn254");
        bytes32 bn254Scheme = governance.PROOF_SCHEME_BN254_GROTH16();
        bytes32 bn254TeeScheme = governance.PROOF_SCHEME_BN254_GROTH16_TEE_V1();

        // Tentativa de configurar PROOF_SCHEME_BN254_GROTH16 para rotação emergencial deve reverter.
        vm.prank(address(governance));
        vm.expectRevert(Governance.Bn254SchemeForbiddenForEmergencyRotation.selector);
        governance.configureSlhDsaEmergencyFallback(
            slhDsaQuorumRoot,
            slhDsaVKey,
            bn254Scheme,
            bftAdapter,
            true
        );

        // Tentativa de configurar PROOF_SCHEME_BN254_GROTH16_TEE_V1 também deve reverter.
        vm.prank(address(governance));
        vm.expectRevert(Governance.Bn254SchemeForbiddenForEmergencyRotation.selector);
        governance.configureSlhDsaEmergencyFallback(
            slhDsaQuorumRoot,
            slhDsaVKey,
            bn254TeeScheme,
            bftAdapter,
            true
        );

        require(
            !governance.slhDsaStarkVerificationEnabled(),
            "BN254 rejection must leave SLH-DSA verification disabled"
        );
    }

    function testRevokedBftProofSchemeFailsClosed() public {
        bytes32 bn254Scheme = governance.PROOF_SCHEME_BN254_GROTH16();
        vm.prank(address(governance));
        governance.revokeProofScheme(bn254Scheme);

        bytes32 proposalId = governance.createProposal(
            keccak256("after-bn254-revocation"),
            "Must fail closed once BN254 scheme is revoked",
            1 days
        );
        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            proposalId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory proof = _makeGroth16Proof(bftVKey, pv);

        vm.expectRevert(Governance.ProofSchemeRevoked.selector);
        governance.ratifyWithProof(proposalId, pv, proof);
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

        bytes memory pv = _encodeBftPublicValues(
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            actionId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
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
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            zeroActionId,
            1,
            true,
            3,
            INITIAL_TOTAL_WEIGHT
        );
        bytes memory zeroProof = _makeGroth16Proof(bftVKey, zeroPv);
        governance.ratifyWithProof(zeroActionId, zeroPv, zeroProof);
        vm.warp(block.timestamp + TIMELOCK_DELAY);
        vm.expectRevert(Governance.ExecutionFailed.selector);
        governance.executeProposal(zeroActionId);
        require(governance.slhDsaQuorumRoot() == slhRoot, "slhDsaQuorumRoot must remain unchanged");
    }
}
