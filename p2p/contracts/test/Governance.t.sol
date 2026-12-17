// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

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

    function setUp() public {
        bftVKey = _vkey("openclaw-bft-quorum-v1");
        verifier = new ArkheZkVerifier(address(this), _testVerifyingKey());
        governance = new Governance(
            verifier,
            bftVKey,
            genesisValidatorSetHash,
            INITIAL_EPOCH,
            INITIAL_TOTAL_WEIGHT,
            TIMELOCK_DELAY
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
        bytes32 slhDsaVKey,
        bool enableStark
    ) internal {
        bytes memory cfgCallData = abi.encodeCall(
            Governance.configureSlhDsaEmergencyFallback,
            (quorumRoot, slhDsaVKey, enableStark)
        );
        bytes32 cfgId = governance.createActionProposal(
            keccak256("configure-slh-dsa-emergency-fallback"),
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
        bytes32 slhDsaVKey = _vkey("arkhe-slh-dsa-emergency-stark-v1");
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
        bytes memory proof = _makeGroth16Proof(slhDsaVKey, pv);

        vm.expectRevert(Governance.SlhDsaEmergencyVerificationDisabled.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, proof);

        // Ativa o fallback constitucional via proposta com timelock.
        _configureSlhDsaFallbackViaGovernance(slhDsaQuorumRoot, slhDsaVKey, true);

        // Rejeita prova forjada ou quorumRoot divergente.
        bytes memory forgedProof = _makeGroth16Proof(_vkey("wrong-slh-vkey"), pv);
        vm.expectRevert(Governance.InvalidProof.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, pv, forgedProof);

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
        bytes memory wrongRootProof = _makeGroth16Proof(slhDsaVKey, wrongRootPv);
        vm.expectRevert(Governance.SlhDsaQuorumRootMismatch.selector);
        governance.ratifyEmergencySlhDsaRotation(proposalId, wrongRootPv, wrongRootProof);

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
    }

    function testEmergencySlhDsaCommitmentRequiresRatifiedTimelock() public {
        bytes32 slhRoot = keccak256("arkhe-slh-dsa-sha2-128s-quorum-root-phase1");

        // Direct external call without ratified timelocked self-governance must revert.
        vm.expectRevert(Governance.OnlySelf.selector);
        governance.setEmergencySlhDsaQuorumRoot(slhRoot);

        // Phase 2 STARK rotation hook must remain fail-closed (no fake/stubbed verifier in Phase 1).
        vm.expectRevert(Governance.SlhDsaStarkVerificationDeferredToPhase2.selector);
        governance.rotateEmergencyAuthorityWithSlhDsaStark(
            keccak256("next-valset"),
            INITIAL_EPOCH + 1,
            INITIAL_TOTAL_WEIGHT,
            "",
            ""
        );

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
