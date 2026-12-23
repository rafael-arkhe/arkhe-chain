// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 selector) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
}

contract AegisPolicyRegistryTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant POLICY_ID = keccak256("aegis-policy-prod-01");
    bytes32 private constant MODEL_ID = keccak256("chatevm-mock-v0");
    bytes32 private constant SCOPE_CHAT = keccak256("scope:chat:governed");
    bytes32 private constant SCOPE_STRICT = keccak256("scope:chat:strict");

    AegisPolicyRegistry private registry;

    function setUp() public {
        vm.warp(1_700_000_000);
        registry = new AegisPolicyRegistry();
    }

    function test_versioned_policies_preserve_previous_versions_immutably() public {
        uint64 expV1 = uint64(block.timestamp + 1 days);
        uint256 v1 = registry.registerPolicy(
            POLICY_ID, MODEL_ID, AegisPolicyRegistry.RiskLevel.MEDIUM, SCOPE_CHAT, expV1, keccak256("doc-v1")
        );
        assert(v1 == 1);

        vm.warp(block.timestamp + 60);
        uint64 expV2 = uint64(block.timestamp + 7 days);
        uint256 v2 = registry.registerPolicy(
            POLICY_ID, bytes32(0), AegisPolicyRegistry.RiskLevel.HIGH, SCOPE_STRICT, expV2, keccak256("doc-v2")
        );
        assert(v2 == 2);
        assert(registry.latestVersion(POLICY_ID) == 2);

        // Versão 1 permanece integralmente imutável para auditoria histórica de recibos.
        AegisPolicyRegistry.PolicyRecord memory recV1 = registry.getPolicyVersion(POLICY_ID, 1);
        assert(recV1.version == 1);
        assert(recV1.modelId == MODEL_ID);
        assert(recV1.riskLevel == AegisPolicyRegistry.RiskLevel.MEDIUM);
        assert(recV1.actionScope == SCOPE_CHAT);
        assert(recV1.expiresAt == expV1);
        assert(recV1.metadataHash == keccak256("doc-v1"));

        AegisPolicyRegistry.PolicyRecord memory recV2 = registry.getLatestPolicy(POLICY_ID);
        assert(recV2.version == 2);
        assert(recV2.modelId == bytes32(0));
        assert(recV2.riskLevel == AegisPolicyRegistry.RiskLevel.HIGH);
        assert(recV2.actionScope == SCOPE_STRICT);
        assert(recV2.expiresAt == expV2);
    }

    function test_rejects_expired_policy_and_detects_runtime_expiry() public {
        // Expirada no momento do registro
        vm.expectRevert(AegisPolicyRegistry.PolicyExpired.selector);
        registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_CHAT,
            uint64(block.timestamp),
            keccak256("doc-expired")
        );

        uint64 exp = uint64(block.timestamp + 300);
        uint256 v1 = registry.registerPolicy(
            POLICY_ID, MODEL_ID, AegisPolicyRegistry.RiskLevel.LOW, SCOPE_CHAT, exp, keccak256("doc-v1")
        );

        (bool activeBefore, bytes32 reasonBefore) = registry.isPolicyVersionActive(POLICY_ID, v1);
        assert(activeBefore && reasonBefore == ReasonCodes.APPROVED);

        vm.warp(exp);
        (bool activeAfter, bytes32 reasonAfter) = registry.isPolicyVersionActive(POLICY_ID, v1);
        assert(!activeAfter && reasonAfter == ReasonCodes.REJECTED_POLICY_EXPIRED);
    }

    function test_rejects_unauthorized_issuer_and_allows_delegated_issuer() public {
        address attacker = address(0xBEEF);
        vm.prank(attacker);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_CHAT,
            uint64(block.timestamp + 1 hours),
            keccak256("doc")
        );

        // Admin autoriza emissor delegado
        address delegate = address(0xCAFE);
        registry.setAuthorizedIssuer(delegate, true);

        vm.prank(delegate);
        uint256 v1 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_CHAT,
            uint64(block.timestamp + 1 hours),
            keccak256("doc-delegate")
        );
        assert(v1 == 1);
        assert(registry.getPolicyVersion(POLICY_ID, 1).issuer == delegate);

        // Revogação do emissor bloqueia novos registros
        registry.setAuthorizedIssuer(delegate, false);
        vm.prank(delegate);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_CHAT,
            uint64(block.timestamp + 2 hours),
            keccak256("doc-delegate-2")
        );
    }

    function test_revoke_policy_preserves_immutable_record() public {
        uint64 exp = uint64(block.timestamp + 1 days);
        uint256 v1 = registry.registerPolicy(
            POLICY_ID, MODEL_ID, AegisPolicyRegistry.RiskLevel.CRITICAL, SCOPE_STRICT, exp, keccak256("doc-critical")
        );

        registry.revokePolicyVersion(POLICY_ID, v1, ReasonCodes.REJECTED_POLICY_REVOKED);
        assert(registry.isPolicyVersionRevoked(POLICY_ID, v1));

        (bool active, bytes32 reason) = registry.isPolicyVersionActive(POLICY_ID, v1);
        assert(!active && reason == ReasonCodes.REJECTED_POLICY_REVOKED);

        // O registro histórico continua intacto após revogação.
        AegisPolicyRegistry.PolicyRecord memory rec = registry.getPolicyVersion(POLICY_ID, v1);
        assert(rec.expiresAt == exp);
        assert(rec.metadataHash == keccak256("doc-critical"));
    }

    function test_typed_claims_and_typed_edges_whitepaper_ontology() public {
        uint256 v1 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            SCOPE_CHAT,
            uint64(block.timestamp + 1 days),
            keccak256("doc-ontology")
        );

        bytes32 claimA = keccak256("claim-prediction-01");
        bytes32 claimB = keccak256("claim-evidence-01");

        registry.registerClaim(
            claimA,
            AegisPolicyRegistry.ClaimKind.PREDICTION,
            POLICY_ID,
            v1,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            keccak256("payload-a")
        );
        registry.registerClaim(
            claimB,
            AegisPolicyRegistry.ClaimKind.EVIDENCE_BUNDLE,
            POLICY_ID,
            v1,
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("payload-b")
        );

        // Registra arestas tipadas (distinção derivação vs interpretação + governança/evidência).
        bytes32 edgeDeriv = registry.registerEdge(claimA, claimB, AegisPolicyRegistry.EdgeKind.DERIVATION);
        bytes32 edgeInterp = registry.registerEdge(claimA, claimB, AegisPolicyRegistry.EdgeKind.INTERPRETATION);
        bytes32 edgeGov = registry.registerEdge(claimB, claimA, AegisPolicyRegistry.EdgeKind.GOVERNANCE);

        assert(edgeDeriv != edgeInterp);
        assert(registry.getEdge(edgeDeriv).kind == AegisPolicyRegistry.EdgeKind.DERIVATION);
        assert(registry.getEdge(edgeInterp).kind == AegisPolicyRegistry.EdgeKind.INTERPRETATION);
        assert(registry.getEdge(edgeGov).kind == AegisPolicyRegistry.EdgeKind.GOVERNANCE);

        // Rejeita aresta duplicada e claim inexistente
        vm.expectRevert(AegisPolicyRegistry.EdgeAlreadyExists.selector);
        registry.registerEdge(claimA, claimB, AegisPolicyRegistry.EdgeKind.DERIVATION);

        vm.expectRevert(AegisPolicyRegistry.ClaimNotFound.selector);
        registry.registerEdge(claimA, keccak256("missing"), AegisPolicyRegistry.EdgeKind.EVIDENCE);
    }

    function test_skill_pinning_role_separation_blocks_admin_and_authorized_issuer() public {
        address governance = address(0x607E);
        address relayer = address(0xAE1A);
        address issuer = address(0xCAFE);
        bytes32 skillId = keccak256("juno-1:5145:skill.swap.v1");
        bytes32 skillHash = sha256("skill-manifest-v1");
        bytes32 reasonHash = keccak256("compromised-dependency");

        registry.setAuthorizedIssuer(issuer, true);

        // Antes da inicialização de governance/relayer, admin e authorizedIssuer falham com Unauthorized.
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.pinSkill(skillId, skillHash);

        vm.prank(issuer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.pinSkill(skillId, skillHash);

        // Conflito de papéis: admin e authorizedIssuer não podem assumir governance nem relayer.
        vm.expectRevert(AegisPolicyRegistry.RoleConflict.selector);
        registry.setGovernance(address(this));

        vm.expectRevert(AegisPolicyRegistry.RoleConflict.selector);
        registry.setGovernance(issuer);

        registry.setGovernance(governance);

        vm.prank(governance);
        vm.expectRevert(AegisPolicyRegistry.RoleConflict.selector);
        registry.setRelayer(address(this));

        vm.prank(governance);
        vm.expectRevert(AegisPolicyRegistry.RoleConflict.selector);
        registry.setRelayer(issuer);

        vm.prank(governance);
        registry.setRelayer(relayer);

        // Admin e authorizedIssuer não podem chamar pinSkill, revokeSkill nem emergencyRevokeSkill.
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.pinSkill(skillId, skillHash);

        vm.prank(issuer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.pinSkill(skillId, skillHash);

        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.revokeSkill(skillId);

        vm.prank(issuer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.revokeSkill(skillId);

        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.emergencyRevokeSkill(skillId, reasonHash);

        vm.prank(issuer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.emergencyRevokeSkill(skillId, reasonHash);

        // Relayer não pode chamar pinSkill nem revokeSkill; governance não pode chamar emergencyRevokeSkill.
        vm.prank(relayer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.pinSkill(skillId, skillHash);

        vm.prank(governance);
        registry.pinSkill(skillId, skillHash);

        vm.prank(relayer);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.revokeSkill(skillId);

        vm.prank(governance);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.emergencyRevokeSkill(skillId, reasonHash);

        // Governance e relayer têm êxito em suas respectivas funções.
        (bool allowed, bytes32 reason) = registry.verifySkill(skillId, skillHash);
        assert(allowed && reason == ReasonCodes.APPROVED);

        vm.prank(relayer);
        registry.emergencyRevokeSkill(skillId, reasonHash);

        vm.prank(governance);
        registry.revokeSkill(skillId);

        (bool allowedAfterRevoke, bytes32 reasonAfterRevoke) = registry.verifySkill(skillId, skillHash);
        assert(!allowedAfterRevoke && reasonAfterRevoke == ReasonCodes.REJECTED_REVOKED_SKILL);
    }

    function test_emergency_revoke_timelock_48h_and_governance_cancel() public {
        address governance = address(0x607E);
        address relayer = address(0xAE1A);
        bytes32 skillId = keccak256("juno-1:5145:skill.oracle.v1");
        bytes32 skillHash = sha256("oracle-skill-v1");
        bytes32 wrongHash = sha256("oracle-skill-tampered");
        bytes32 reasonHash = keccak256("incident-2026-001");

        registry.setGovernance(governance);
        vm.prank(governance);
        registry.setRelayer(relayer);

        // Skill não pinado retorna REJECTED_UNPINNED_SKILL.
        (bool unpinnedOk, bytes32 unpinnedReason) = registry.verifySkill(skillId, skillHash);
        assert(!unpinnedOk && unpinnedReason == ReasonCodes.REJECTED_UNPINNED_SKILL);

        vm.prank(governance);
        registry.pinSkill(skillId, skillHash);

        // Hash divergente retorna REJECTED_SKILL_HASH_MISMATCH.
        (bool mismatchOk, bytes32 mismatchReason) = registry.verifySkill(skillId, wrongHash);
        assert(!mismatchOk && mismatchReason == ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);

        // Relayer agenda revogação emergencial com timelock de 48h (172800s).
        uint256 scheduledAt = block.timestamp;
        vm.prank(relayer);
        registry.emergencyRevokeSkill(skillId, reasonHash);
        assert(registry.EMERGENCY_REVOKE_TIMELOCK() == 172_800);

        // Em block.timestamp + 48 hours - 1 o skill permanece ativo.
        vm.warp(scheduledAt + 48 hours - 1);
        (bool activeBeforeCutoff, bytes32 reasonBeforeCutoff) = registry.verifySkill(skillId, skillHash);
        assert(activeBeforeCutoff && reasonBeforeCutoff == ReasonCodes.APPROVED);

        // Em block.timestamp + 48 hours retorna REJECTED_REVOKED_SKILL.
        vm.warp(scheduledAt + 48 hours);
        (bool activeAtCutoff, bytes32 reasonAtCutoff) = registry.verifySkill(skillId, skillHash);
        assert(!activeAtCutoff && reasonAtCutoff == ReasonCodes.REJECTED_REVOKED_SKILL);

        // Caminho de cancelamento por governance antes da expiração das 48h.
        bytes32 skillId2 = keccak256("juno-1:5145:skill.cancel.v1");
        bytes32 skillHash2 = sha256("cancel-skill-v1");
        vm.prank(governance);
        registry.pinSkill(skillId2, skillHash2);

        uint256 scheduledAt2 = block.timestamp;
        vm.prank(relayer);
        registry.emergencyRevokeSkill(skillId2, reasonHash);

        vm.warp(scheduledAt2 + 24 hours);
        vm.prank(governance);
        registry.cancelEmergencyRevokeSkill(skillId2);

        // Mesmo após 48h do agendamento original, o skill cancelado permanece ativo.
        vm.warp(scheduledAt2 + 48 hours + 1);
        (bool stillActive, bytes32 stillReason) = registry.verifySkill(skillId2, skillHash2);
        assert(stillActive && stillReason == ReasonCodes.APPROVED);
    }

    /// @notice Teste consumidor pós-bootstrap: após `setGovernance`, apenas `governance` pode alterar emissores e quórum de replicadores.
    function testPostBootstrapIssuerAndReplicatorQuorumMutationsRequireGovernance() public {
        address governance = address(0x607E);
        address candidate = address(0xC4D1);
        address outsider = address(0xBEEF);

        registry.setGovernance(governance);

        // Após bootstrap, admin não pode autorizar novos emissores nem alterar minReplicatorQuorum.
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setAuthorizedIssuer(candidate, true);

        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setMinReplicatorQuorum(3);

        // Terceiro não autorizado também é bloqueado.
        vm.prank(outsider);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setAuthorizedIssuer(candidate, true);

        vm.prank(outsider);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setMinReplicatorQuorum(3);

        // Governance pode autorizar emissores e ajustar minReplicatorQuorum, emitindo os eventos correspondentes.
        vm.expectEmit(true, false, false, true, address(registry));
        emit AegisPolicyRegistry.IssuerAuthorizationUpdated(candidate, true);
        vm.prank(governance);
        registry.setAuthorizedIssuer(candidate, true);
        assert(registry.authorizedIssuers(candidate));

        vm.expectEmit(false, false, false, true, address(registry));
        emit AegisPolicyRegistry.MinReplicatorQuorumUpdated(2, 3);
        vm.prank(governance);
        registry.setMinReplicatorQuorum(3);
        assert(registry.minReplicatorQuorum() == 3);

        // Admin também não pode revogar emissores após bootstrap; governance pode revogar.
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.setAuthorizedIssuer(candidate, false);
        assert(registry.authorizedIssuers(candidate));

        vm.expectEmit(true, false, false, true, address(registry));
        emit AegisPolicyRegistry.IssuerAuthorizationUpdated(candidate, false);
        vm.prank(governance);
        registry.setAuthorizedIssuer(candidate, false);
        assert(!registry.authorizedIssuers(candidate));
    }
}
