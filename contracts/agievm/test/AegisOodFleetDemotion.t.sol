// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {IFleetOodDemotionHook} from "../src/IFleetOodDemotionHook.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

interface Vm {
    function warp(uint256 newTimestamp) external;
    function prank(address msgSender) external;
    function expectRevert(bytes4 selector) external;
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData, address emitter) external;
}

/// @title AegisOodFleetDemotionTest
/// @notice Testes consumidores/integração do hook `IFleetOodDemotionHook` em `AegisPolicyRegistry`.
contract AegisOodFleetDemotionTest {
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    bytes32 private constant POLICY_ID = keccak256("aegis-policy-l10-fleet-01");
    bytes32 private constant MODEL_ID = keccak256("arkhe-l10-model-v1");
    bytes32 private constant SCOPE_FLEET = keccak256("scope:fleet:governed");

    bytes32 private constant INSTANCE_A = keccak256("l10-instance-alpha");
    bytes32 private constant INSTANCE_B = keccak256("l10-instance-beta");
    bytes32 private constant INSTANCE_C = keccak256("l10-instance-gamma");

    AegisPolicyRegistry private registry;
    uint256 private policyVersion;

    function setUp() public {
        vm.warp(1_700_000_000);
        registry = new AegisPolicyRegistry();
        policyVersion = registry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.HIGH,
            SCOPE_FLEET,
            uint64(block.timestamp + 7 days),
            keccak256("policy-doc-l10")
        );
    }

    function testTriggersGraduatedDemotionOnFleetOodShift() public {
        IFleetOodDemotionHook hook = IFleetOodDemotionHook(address(registry));
        uint64 epoch = 1;
        bytes32 evidenceA = keccak256("ood-evidence-alpha-e1");
        bytes32 evidenceADup = keccak256("ood-evidence-alpha-e1-duplicate");
        bytes32 evidenceB = keccak256("ood-evidence-beta-e1");
        bytes32 evidenceC = keccak256("ood-evidence-gamma-e1");

        assert(hook.oodDemotionQuorum() == 2);
        assert(hook.getPolicyStage(POLICY_ID) == 0);

        // Um único reporte de instância não deve rebaixar o estágio da política.
        hook.reportFleetOodShift(POLICY_ID, INSTANCE_A, evidenceA, epoch);
        assert(hook.getPolicyStage(POLICY_ID) == 0);
        assert(hook.getOodReportCount(POLICY_ID, epoch) == 1);
        assert(hook.hasReportedOodInEpoch(POLICY_ID, epoch, INSTANCE_A));

        // Reportes duplicados da mesma instância na mesma época não inflam o quórum nem rebaixam.
        hook.reportFleetOodShift(POLICY_ID, INSTANCE_A, evidenceADup, epoch);
        assert(hook.getPolicyStage(POLICY_ID) == 0);
        assert(hook.getOodReportCount(POLICY_ID, epoch) == 1);

        // Segunda instância distinta atinge o quórum (2) e dispara rebaixamento automático com evento verificável.
        vm.expectEmit(true, false, false, true, address(registry));
        emit IFleetOodDemotionHook.FleetOodDemotionTriggered(POLICY_ID, 0, 1, 2, evidenceB);
        hook.reportFleetOodShift(POLICY_ID, INSTANCE_B, evidenceB, epoch);

        assert(hook.getPolicyStage(POLICY_ID) == 1);
        assert(hook.getOodReportCount(POLICY_ID, epoch) == 2);
        assert(hook.hasReportedOodInEpoch(POLICY_ID, epoch, INSTANCE_B));

        // Terceira instância na mesma época é contabilizada para auditoria sem rebaixar duas vezes na mesma janela.
        hook.reportFleetOodShift(POLICY_ID, INSTANCE_C, evidenceC, epoch);
        assert(hook.getPolicyStage(POLICY_ID) == 1);
        assert(hook.getOodReportCount(POLICY_ID, epoch) == 3);
    }

    function testGraduatedDemotionReachesHaltAcrossEpochsAndDeactivatesPolicy() public {
        IFleetOodDemotionHook hook = IFleetOodDemotionHook(address(registry));

        for (uint64 epoch = 1; epoch <= 4; epoch++) {
            bytes32 digestA = keccak256(abi.encode("ood-a", epoch));
            bytes32 digestB = keccak256(abi.encode("ood-b", epoch));

            hook.reportFleetOodShift(POLICY_ID, INSTANCE_A, digestA, epoch);
            assert(hook.getPolicyStage(POLICY_ID) == uint8(epoch - 1));

            vm.expectEmit(true, false, false, true, address(registry));
            emit IFleetOodDemotionHook.FleetOodDemotionTriggered(POLICY_ID, uint8(epoch - 1), uint8(epoch), 2, digestB);
            hook.reportFleetOodShift(POLICY_ID, INSTANCE_B, digestB, epoch);
            assert(hook.getPolicyStage(POLICY_ID) == uint8(epoch));
        }

        // Estágio 4 (HALT) desativa a política em modo fail-closed.
        (bool activeAtHalt, bytes32 reasonAtHalt) = registry.isPolicyVersionActive(POLICY_ID, policyVersion);
        assert(!activeAtHalt && reasonAtHalt == ReasonCodes.REJECTED_POLICY_REVOKED);

        // Novo quórum na época 5 mantém o estágio limitado a MAX_GRADUATED_STAGE (4).
        hook.reportFleetOodShift(POLICY_ID, INSTANCE_A, keccak256("ood-a-e5"), 5);
        hook.reportFleetOodShift(POLICY_ID, INSTANCE_B, keccak256("ood-b-e5"), 5);
        assert(hook.getPolicyStage(POLICY_ID) == 4);
    }

    function testPromotePolicyStageEnforcesStepByStepInvariantWithoutSkipping() public {
        address governance = address(0x607E);
        address relayer = address(0xAE1A);

        registry.setGovernance(governance);
        vm.prank(governance);
        registry.setRelayer(relayer);

        // Relayer autorizado reporta OOD em duas épocas distintas -> estágio avança de 0 para 2.
        vm.prank(relayer);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_A, keccak256("e1-a"), 1);
        vm.prank(relayer);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_B, keccak256("e1-b"), 1);
        vm.prank(relayer);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_A, keccak256("e2-a"), 2);
        vm.prank(relayer);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_B, keccak256("e2-b"), 2);
        assert(registry.getPolicyStage(POLICY_ID) == 2);

        // Pular estágios na promoção (2 -> 0) é bloqueado em modo fail-closed.
        vm.prank(governance);
        vm.expectRevert(AegisPolicyRegistry.InvalidStageTransition.selector);
        registry.promotePolicyStage(POLICY_ID, 0);

        // Admin não pode promover após governança inicializada.
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.promotePolicyStage(POLICY_ID, 1);

        // Promoção válida passo a passo (2 -> 1 -> 0).
        vm.prank(governance);
        registry.promotePolicyStage(POLICY_ID, 1);
        assert(registry.getPolicyStage(POLICY_ID) == 1);

        vm.prank(governance);
        registry.promotePolicyStage(POLICY_ID, 0);
        assert(registry.getPolicyStage(POLICY_ID) == 0);

        // Não é possível promover além de NOMINAL (0).
        vm.prank(governance);
        vm.expectRevert(AegisPolicyRegistry.InvalidStageTransition.selector);
        registry.promotePolicyStage(POLICY_ID, 0);
    }

    function testRejectsUnauthorizedReporterAndInvalidOodInputs() public {
        address attacker = address(0xBEEF);

        vm.prank(attacker);
        vm.expectRevert(AegisPolicyRegistry.Unauthorized.selector);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_A, keccak256("evidence"), 1);

        vm.expectRevert(AegisPolicyRegistry.PolicyVersionNotFound.selector);
        registry.reportFleetOodShift(keccak256("unknown-policy"), INSTANCE_A, keccak256("evidence"), 1);

        vm.expectRevert(AegisPolicyRegistry.InvalidOodReport.selector);
        registry.reportFleetOodShift(POLICY_ID, bytes32(0), keccak256("evidence"), 1);

        vm.expectRevert(AegisPolicyRegistry.InvalidOodReport.selector);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_A, bytes32(0), 1);

        vm.expectRevert(AegisPolicyRegistry.InvalidOodQuorum.selector);
        registry.setOodDemotionQuorum(0);

        vm.expectRevert(AegisPolicyRegistry.InvalidOodQuorum.selector);
        registry.setOodDemotionQuorum(1);

        // Quórum configurável para 3 instâncias distintas.
        registry.setOodDemotionQuorum(3);
        assert(registry.oodDemotionQuorum() == 3);

        registry.reportFleetOodShift(POLICY_ID, INSTANCE_A, keccak256("e10-a"), 10);
        registry.reportFleetOodShift(POLICY_ID, INSTANCE_B, keccak256("e10-b"), 10);
        assert(registry.getPolicyStage(POLICY_ID) == 0);

        registry.reportFleetOodShift(POLICY_ID, INSTANCE_C, keccak256("e10-c"), 10);
        assert(registry.getPolicyStage(POLICY_ID) == 1);
    }
}
