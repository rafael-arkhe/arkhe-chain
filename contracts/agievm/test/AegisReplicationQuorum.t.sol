// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 selector) external;
}

/// @title AegisReplicationQuorumTest
/// @notice Valida o quórum fail-closed de replicadores distintos e independentes em `AegisPolicyRegistry`.
contract AegisReplicationQuorumTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant POLICY_ID = keccak256("aegis-policy-consensus-01");
    bytes32 private constant MODEL_ID = keccak256("chatevm-consensus-v1");
    bytes32 private constant SCOPE_CONSENSUS = keccak256("scope:consensus:verdict");
    bytes32 private constant VERDICT_HASH = keccak256("verdict-consensus-epoch-001");

    address private constant REPLICATOR_A = address(0xA101);
    address private constant REPLICATOR_B = address(0xB202);
    address private constant REPLICATOR_C = address(0xC303);
    address private constant UNAUTHORIZED = address(0xDEAD);

    AegisPolicyRegistry private registry;
    uint256 private policyVersion;

    function setUp() public {
        vm.warp(1_700_000_000);
        registry = new AegisPolicyRegistry();
        registry.setAuthorizedIssuer(REPLICATOR_A, true);
        registry.setAuthorizedIssuer(REPLICATOR_B, true);
        registry.setAuthorizedIssuer(REPLICATOR_C, true);

        policyVersion = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_CONSENSUS,
            uint64(block.timestamp + 7 days),
            keccak256("policy-consensus-meta-v1")
        );
    }

    /// @notice Teste consumidor canônico: exige quórum >= 2 de replicadores distintos e bloqueia atalho single-issuer e duplicatas.
    function testRequiresDistinctIndependentReplicatorQuorum() public {
        // Quórum mínimo fail-closed inicia em 2 e não pode ser reduzido abaixo de 2.
        assert(registry.minReplicatorQuorum() == 2);

        vm.expectRevert(AegisPolicyRegistry.InsufficientReplicatorQuorum.selector);
        registry.setMinReplicatorQuorum(0);

        vm.expectRevert(AegisPolicyRegistry.InsufficientReplicatorQuorum.selector);
        registry.setMinReplicatorQuorum(1);

        // Atalho single-issuer para regra de governança/consenso é bloqueado.
        vm.prank(REPLICATOR_A);
        vm.expectRevert(AegisPolicyRegistry.InsufficientReplicatorQuorum.selector);
        registry.registerClaim(
            VERDICT_HASH,
            AegisPolicyRegistry.ClaimKind.GOVERNANCE_RULE,
            POLICY_ID,
            policyVersion,
            AegisPolicyRegistry.RiskLevel.HIGH,
            keccak256("single-issuer-bypass")
        );

        // Veredito desconhecido começa inativo e falha em modo fail-closed.
        (bool activeInitial, bytes32 reasonInitial) = registry.isConsensusVerdictActive(VERDICT_HASH);
        assert(!activeInitial && reasonInitial == ReasonCodes.REJECTED_UNREGISTERED_CLAIM);

        vm.expectRevert(AegisPolicyRegistry.InsufficientReplicatorQuorum.selector);
        registry.assertConsensusVerdictActive(VERDICT_HASH);

        // Replicador não autorizado é bloqueado.
        vm.prank(UNAUTHORIZED);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);

        // 1º replicador distinto submete atestação: estado deve permanecer em HOLD (pendente).
        vm.prank(REPLICATOR_A);
        (AegisPolicyRegistry.VerdictStatus status1, uint256 count1) =
            registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);
        assert(status1 == AegisPolicyRegistry.VerdictStatus.HOLD);
        assert(count1 == 1);
        assert(registry.hasAttested(VERDICT_HASH, REPLICATOR_A));
        assert(!registry.hasAttested(VERDICT_HASH, REPLICATOR_B));

        (bool activeAfterOne, bytes32 reasonAfterOne) = registry.isConsensusVerdictActive(VERDICT_HASH);
        assert(!activeAfterOne && reasonAfterOne == ReasonCodes.SAFETY_HOLD);

        vm.expectRevert(AegisPolicyRegistry.InsufficientReplicatorQuorum.selector);
        registry.assertConsensusVerdictActive(VERDICT_HASH);

        // Voto duplicado do mesmo replicador é rejeitado e não promove o veredito.
        vm.prank(REPLICATOR_A);
        vm.expectRevert(AegisPolicyRegistry.DuplicateReplicatorAttestation.selector);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);

        AegisPolicyRegistry.ConsensusVerdict memory heldVerdict = registry.getConsensusVerdict(VERDICT_HASH);
        assert(heldVerdict.status == AegisPolicyRegistry.VerdictStatus.HOLD);
        assert(heldVerdict.attestationCount == 1);
        assert(heldVerdict.activatedAt == 0);

        // 2º replicador distinto atinge minReplicatorQuorum (2) e ativa o veredito.
        vm.warp(block.timestamp + 30);
        vm.prank(REPLICATOR_B);
        (AegisPolicyRegistry.VerdictStatus status2, uint256 count2) =
            registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);
        assert(status2 == AegisPolicyRegistry.VerdictStatus.ACTIVE);
        assert(count2 == 2);
        assert(registry.hasAttested(VERDICT_HASH, REPLICATOR_B));

        (bool activeAfterTwo, bytes32 reasonAfterTwo) = registry.isConsensusVerdictActive(VERDICT_HASH);
        assert(activeAfterTwo && reasonAfterTwo == ReasonCodes.APPROVED);

        registry.assertConsensusVerdictActive(VERDICT_HASH);

        AegisPolicyRegistry.ConsensusVerdict memory activeVerdict = registry.getConsensusVerdict(VERDICT_HASH);
        assert(activeVerdict.status == AegisPolicyRegistry.VerdictStatus.ACTIVE);
        assert(activeVerdict.attestationCount == 2);
        assert(activeVerdict.activatedAt == uint64(block.timestamp));
    }

    function testHigherQuorumRequiresAllDistinctReplicators() public {
        registry.setMinReplicatorQuorum(3);
        assert(registry.minReplicatorQuorum() == 3);

        bytes32 verdict3 = keccak256("verdict-quorum-3");

        vm.prank(REPLICATOR_A);
        (AegisPolicyRegistry.VerdictStatus s1, uint256 c1) =
            registry.submitReplicationAttestation(verdict3, POLICY_ID, policyVersion);
        assert(s1 == AegisPolicyRegistry.VerdictStatus.HOLD && c1 == 1);

        vm.prank(REPLICATOR_B);
        (AegisPolicyRegistry.VerdictStatus s2, uint256 c2) =
            registry.submitReplicationAttestation(verdict3, POLICY_ID, policyVersion);
        assert(s2 == AegisPolicyRegistry.VerdictStatus.HOLD && c2 == 2);

        (bool activeAtTwo, bytes32 reasonAtTwo) = registry.isConsensusVerdictActive(verdict3);
        assert(!activeAtTwo && reasonAtTwo == ReasonCodes.SAFETY_HOLD);

        // Duplicata de REPLICATOR_B não completa o quórum de 3.
        vm.prank(REPLICATOR_B);
        vm.expectRevert(AegisPolicyRegistry.DuplicateReplicatorAttestation.selector);
        registry.submitReplicationAttestation(verdict3, POLICY_ID, policyVersion);

        // 3º replicador distinto ativa o veredito.
        vm.prank(REPLICATOR_C);
        (AegisPolicyRegistry.VerdictStatus s3, uint256 c3) =
            registry.submitReplicationAttestation(verdict3, POLICY_ID, policyVersion);
        assert(s3 == AegisPolicyRegistry.VerdictStatus.ACTIVE && c3 == 3);

        (bool activeAtThree, bytes32 reasonAtThree) = registry.isConsensusVerdictActive(verdict3);
        assert(activeAtThree && reasonAtThree == ReasonCodes.APPROVED);
        registry.assertConsensusVerdictActive(verdict3);
    }

    function testRejectsInvalidOrMismatchedVerdictParameters() public {
        vm.prank(REPLICATOR_A);
        vm.expectRevert(AegisPolicyRegistry.InvalidClaim.selector);
        registry.submitReplicationAttestation(bytes32(0), POLICY_ID, policyVersion);

        vm.prank(REPLICATOR_A);
        vm.expectRevert(AegisPolicyRegistry.PolicyVersionNotFound.selector);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, 99);

        vm.prank(REPLICATOR_A);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);

        uint256 policyVersion2 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_CONSENSUS,
            uint64(block.timestamp + 14 days),
            keccak256("policy-consensus-meta-v2")
        );

        // Segunda atestação com versão de política divergente para o mesmo verdictHash é rejeitada.
        vm.prank(REPLICATOR_B);
        vm.expectRevert(AegisPolicyRegistry.InvalidClaim.selector);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion2);
    }

    function testRaisingQuorumHoldsSubQuorumVerdictUntilNewAttestation() public {
        vm.prank(REPLICATOR_A);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);
        vm.prank(REPLICATOR_B);
        registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);

        (bool activeBeforeRaise,) = registry.isConsensusVerdictActive(VERDICT_HASH);
        assert(activeBeforeRaise);

        // Ao elevar o quórum para 3, o veredito com apenas 2 atestações volta a falhar em modo fail-closed.
        registry.setMinReplicatorQuorum(3);
        (bool activeAfterRaise, bytes32 reasonAfterRaise) = registry.isConsensusVerdictActive(VERDICT_HASH);
        assert(!activeAfterRaise && reasonAfterRaise == ReasonCodes.SAFETY_HOLD);

        vm.expectRevert(AegisPolicyRegistry.InsufficientReplicatorQuorum.selector);
        registry.assertConsensusVerdictActive(VERDICT_HASH);

        // 3º replicador distinto restaura o estado ativo.
        vm.prank(REPLICATOR_C);
        (AegisPolicyRegistry.VerdictStatus status3, uint256 count3) =
            registry.submitReplicationAttestation(VERDICT_HASH, POLICY_ID, policyVersion);
        assert(status3 == AegisPolicyRegistry.VerdictStatus.ACTIVE && count3 == 3);
        registry.assertConsensusVerdictActive(VERDICT_HASH);
    }

    function testPostBootstrapAdminCannotForgeReplicatorsOrMutateQuorum() public {
        address governance = address(0x607E);
        address puppetReplicator = address(0xF001);
        address legitimateReplicator = address(0xD404);
        bytes32 postBootstrapVerdict = keccak256("verdict-post-bootstrap-01");

        registry.setGovernance(governance);

        // Após setGovernance, admin não pode cadastrar replicador fantoche nem alterar o quórum.
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setAuthorizedIssuer(puppetReplicator, true);
        assert(!registry.authorizedIssuers(puppetReplicator));

        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setMinReplicatorQuorum(3);
        assert(registry.minReplicatorQuorum() == 2);

        // Governance controla a elevação de quórum e a admissão de novos replicadores.
        vm.prank(governance);
        registry.setMinReplicatorQuorum(3);
        assert(registry.minReplicatorQuorum() == 3);

        vm.prank(governance);
        registry.setAuthorizedIssuer(legitimateReplicator, true);
        assert(registry.authorizedIssuers(legitimateReplicator));

        // Com 2 atestações, permanece em HOLD; a 3ª atestação do replicador admitido por governance ativa o veredito.
        vm.prank(REPLICATOR_A);
        registry.submitReplicationAttestation(postBootstrapVerdict, POLICY_ID, policyVersion);
        vm.prank(REPLICATOR_B);
        registry.submitReplicationAttestation(postBootstrapVerdict, POLICY_ID, policyVersion);

        (bool activeBeforeThird, bytes32 reasonBeforeThird) = registry.isConsensusVerdictActive(postBootstrapVerdict);
        assert(!activeBeforeThird && reasonBeforeThird == ReasonCodes.SAFETY_HOLD);

        vm.prank(legitimateReplicator);
        (AegisPolicyRegistry.VerdictStatus finalStatus, uint256 finalCount) =
            registry.submitReplicationAttestation(postBootstrapVerdict, POLICY_ID, policyVersion);
        assert(finalStatus == AegisPolicyRegistry.VerdictStatus.ACTIVE && finalCount == 3);
        registry.assertConsensusVerdictActive(postBootstrapVerdict);
    }
}
