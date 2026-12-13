// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 selector) external;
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
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            SCOPE_CHAT,
            expV1,
            keccak256("doc-v1")
        );
        assert(v1 == 1);

        vm.warp(block.timestamp + 60);
        uint64 expV2 = uint64(block.timestamp + 7 days);
        uint256 v2 = registry.registerPolicy(
            POLICY_ID,
            bytes32(0),
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_STRICT,
            expV2,
            keccak256("doc-v2")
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
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_CHAT,
            exp,
            keccak256("doc-v1")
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
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.CRITICAL,
            SCOPE_STRICT,
            exp,
            keccak256("doc-critical")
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
        bytes32 edgeDeriv =
            registry.registerEdge(claimA, claimB, AegisPolicyRegistry.EdgeKind.DERIVATION);
        bytes32 edgeInterp =
            registry.registerEdge(claimA, claimB, AegisPolicyRegistry.EdgeKind.INTERPRETATION);
        bytes32 edgeGov =
            registry.registerEdge(claimB, claimA, AegisPolicyRegistry.EdgeKind.GOVERNANCE);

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
}
