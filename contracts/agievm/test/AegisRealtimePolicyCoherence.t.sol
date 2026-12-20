// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function chainId(uint256 newChainId) external;
    function expectRevert(bytes calldata revertData) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
}

contract AegisRealtimePolicyCoherenceTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant POLICY_ID = keccak256("aegis-policy-crosschain-01");
    bytes32 private constant POLICY_ID_ALT = keccak256("aegis-policy-crosschain-02");
    bytes32 private constant MODEL_ID = keccak256("chatevm-prod-v1");
    bytes32 private constant SCOPE_CHAT = keccak256("scope:chat:governed");
    bytes32 private constant SCOPE_STRICT = keccak256("scope:chat:strict");

    uint64 private constant BASE_TIMESTAMP = 1_700_000_000;

    AegisPolicyRegistry private registry;

    function setUp() public {
        vm.warp(BASE_TIMESTAMP);
        vm.chainId(421614);
        registry = new AegisPolicyRegistry();
    }

    /// @notice Garante coerência em tempo real na transição de política:
    ///         ação cross-chain emitida com `policyEpoch` antigo reverte com `StalePolicyEpoch`;
    ///         ação emitida com o novo `policyEpoch` passa.
    function testRejectsCrossChainActionWithStalePolicyEpoch() public {
        assert(registry.policyEpoch() == 0);

        // Registra versão 1 da política e valida avanço atômico da época para 1.
        vm.expectEmit(true, false, false, true, address(registry));
        emit AegisPolicyRegistry.PolicyEpochAdvanced(POLICY_ID, 1, 421614);
        uint256 v1 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            SCOPE_CHAT,
            BASE_TIMESTAMP + 1 days,
            keccak256("policy-v1")
        );
        assert(v1 == 1);
        assert(registry.policyEpoch() == 1);
        assert(registry.policyEpochById(POLICY_ID) == 1);

        // Ação cross-chain emitida na época 1 é aprovada antes da transição.
        (bool activeAtEpoch1, bytes32 reasonAtEpoch1) = registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 1);
        assert(activeAtEpoch1 && reasonAtEpoch1 == ReasonCodes.APPROVED);

        // Transição em tempo real: nova versão 2 avança atomicamente `policyEpoch` para 2.
        uint64 transitionTs = BASE_TIMESTAMP + 10;
        vm.warp(transitionTs);
        vm.expectEmit(true, false, false, true, address(registry));
        emit AegisPolicyRegistry.PolicyEpochAdvanced(POLICY_ID, 2, 421614);
        uint256 v2 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_STRICT,
            transitionTs + 7 days,
            keccak256("policy-v2")
        );
        assert(v2 == 2);
        assert(registry.policyEpoch() == 2);
        assert(registry.policyEpochById(POLICY_ID) == 2);

        // Ação cross-chain emitida sob a época anterior (1) reverte fail-closed com StalePolicyEpoch(1, 2).
        vm.expectRevert(abi.encodeWithSelector(AegisPolicyRegistry.StalePolicyEpoch.selector, uint64(1), uint64(2)));
        registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 1);

        vm.expectRevert(abi.encodeWithSelector(AegisPolicyRegistry.StalePolicyEpoch.selector, uint64(1), uint64(2)));
        registry.verifyCrossChainPolicyAction(POLICY_ID, v2, 1);

        // Ação cross-chain emitida com o novo `policyEpoch` (2) é aprovada.
        (bool activeAtEpoch2, bytes32 reasonAtEpoch2) = registry.verifyCrossChainPolicyAction(POLICY_ID, v2, 2);
        assert(activeAtEpoch2 && reasonAtEpoch2 == ReasonCodes.APPROVED);
    }

    /// @notice Garante que revogação de política avança `policyEpoch` atomicamente e bloqueia época obsoleta.
    function testRejectsCrossChainActionAfterPolicyRevocationWithStaleEpoch() public {
        uint256 v1 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.CRITICAL,
            SCOPE_STRICT,
            uint64(block.timestamp + 1 days),
            keccak256("policy-critical-v1")
        );
        assert(registry.policyEpoch() == 1);

        // Revogação avança a época de 1 para 2 e emite PolicyEpochAdvanced.
        vm.expectEmit(true, false, false, true, address(registry));
        emit AegisPolicyRegistry.PolicyEpochAdvanced(POLICY_ID, 2, 421614);
        registry.revokePolicyVersion(POLICY_ID, v1, ReasonCodes.REJECTED_POLICY_REVOKED);
        assert(registry.policyEpoch() == 2);
        assert(registry.policyEpochById(POLICY_ID) == 2);

        // Ação cross-chain ainda presa na época pré-revogação (1) reverte com StalePolicyEpoch(1, 2).
        vm.expectRevert(abi.encodeWithSelector(AegisPolicyRegistry.StalePolicyEpoch.selector, uint64(1), uint64(2)));
        registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 1);

        // Mesmo com a época atual (2), a versão revogada retorna fail-closed REJECTED_POLICY_REVOKED.
        (bool active, bytes32 reason) = registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 2);
        assert(!active && reason == ReasonCodes.REJECTED_POLICY_REVOKED);
    }

    /// @notice Rejeita em modo fail-closed ações submetidas com época futura inconsistente durante janela de transição.
    function testRejectsCrossChainActionWithFutureInconsistentEpoch() public {
        uint256 v1 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            SCOPE_CHAT,
            uint64(block.timestamp + 1 days),
            keccak256("policy-v1")
        );
        assert(registry.policyEpoch() == 1);

        vm.expectRevert(abi.encodeWithSelector(AegisPolicyRegistry.StalePolicyEpoch.selector, uint64(2), uint64(1)));
        registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 2);

        vm.expectRevert(abi.encodeWithSelector(AegisPolicyRegistry.StalePolicyEpoch.selector, uint64(0), uint64(1)));
        registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 0);
    }

    /// @notice Valida monotonicidade entre múltiplas políticas e propagação fiel de `sourceChainId`.
    function testPolicyEpochMonotonicAcrossMultiplePoliciesAndChainIds() public {
        uint256 v1 = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.MEDIUM,
            SCOPE_CHAT,
            uint64(block.timestamp + 1 days),
            keccak256("policy-a-v1")
        );
        assert(registry.policyEpoch() == 1);
        assert(registry.policyEpochById(POLICY_ID) == 1);

        vm.chainId(10);
        vm.expectEmit(true, false, false, true, address(registry));
        emit AegisPolicyRegistry.PolicyEpochAdvanced(POLICY_ID_ALT, 2, 10);
        uint256 altV1 = registry.registerPolicy(
            POLICY_ID_ALT,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_STRICT,
            uint64(block.timestamp + 2 days),
            keccak256("policy-b-v1")
        );
        assert(altV1 == 1);
        assert(registry.policyEpoch() == 2);
        assert(registry.policyEpochById(POLICY_ID) == 1);
        assert(registry.policyEpochById(POLICY_ID_ALT) == 2);

        // Ação emitida antes da transição global (época 1) é rejeitada com StalePolicyEpoch(1, 2).
        vm.expectRevert(abi.encodeWithSelector(AegisPolicyRegistry.StalePolicyEpoch.selector, uint64(1), uint64(2)));
        registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 1);

        // Ação sincronizada com a época global atual (2) é aprovada para ambas as políticas ativas.
        (bool activeA, bytes32 reasonA) = registry.verifyCrossChainPolicyAction(POLICY_ID, v1, 2);
        assert(activeA && reasonA == ReasonCodes.APPROVED);

        (bool activeB, bytes32 reasonB) = registry.verifyCrossChainPolicyAction(POLICY_ID_ALT, altV1, 2);
        assert(activeB && reasonB == ReasonCodes.APPROVED);
    }
}
