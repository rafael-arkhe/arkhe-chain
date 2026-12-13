// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {ECDSAVerifier} from "@agievm/ECDSAVerifier.sol";
import {ModelRegistry} from "@agievm/ModelRegistry.sol";
import {ActionGate} from "@agi-n1-src/ActionGate.sol";
import {ReasonCodes} from "@agi-n1-src/ReasonCodes.sol";
import {SafetyPlane} from "@agi-n1-src/SafetyPlane.sol";

/// @title AgiN1ForkTest
/// @notice Validação fork M4 fail-closed do fluxo AGI-N1 contra bloco pinado na Arbitrum Sepolia (chainId 421614).
/// @dev Nunca chama `vm.skip(true)`: falha explicitamente se `RPC_URL` ou `PINNED_BLOCK` estiver ausente ou inválido.
contract AgiN1ForkTest is Test {
    uint256 private constant ARBITRUM_SEPOLIA_CHAIN_ID = 421614;

    uint256 private constant SIGNER_PK = 0xA11CE;
    uint256 private constant GUARDIAN_PK = 0x5AFE01;

    bytes32 private constant GATE_VERSION = keccak256("agi-n1-gate-v1");
    bytes32 private constant POLICY_ID = keccak256("agi-n1-policy-stage0");
    bytes32 private constant MODEL_ID = keccak256("arkhe-agi-n1:1.0.0");
    address private constant MODEL_IMPL = address(0x1001);

    /// @notice Executa o fluxo completo AGI-N1 (aprovação, replay de nonce e veto irreversível) no bloco pinado.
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
        ModelRegistry registry = new ModelRegistry();
        registry.setModel(MODEL_ID, MODEL_IMPL);

        SafetyPlane safetyPlane = new SafetyPlane(verifier, guardian);
        ActionGate gate = new ActionGate(safetyPlane, verifier, registry, GATE_VERSION, POLICY_ID);

        bytes memory pubkey = abi.encodePacked(signer);
        bytes memory payload = bytes("agi-n1-m4-fork-check");

        // 1. Aprovação completa G1 -> G2 -> G3 -> G4 vinculada ao chainId 421614.
        bytes32 proposal1 = keccak256("agi-n1-fork-proposal-1");
        bytes32 digest1 = gate.computeMessageHash(proposal1, MODEL_ID, 1, payload);
        (uint8 v1, bytes32 r1, bytes32 s1) = vm.sign(SIGNER_PK, digest1);
        bytes memory sig1 = abi.encodePacked(r1, s1, v1);

        ActionGate.GateResult memory approvedRes = gate.evaluateAction(
            proposal1, MODEL_ID, 1, payload, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertTrue(approvedRes.approved);
        assertEq(approvedRes.reasonCode, ReasonCodes.APPROVED);
        assertEq(approvedRes.resolvedModel, MODEL_IMPL);

        // 2. Replay de nonce rejeitado no G3.
        ActionGate.GateResult memory replayRes = gate.evaluateAction(
            proposal1, MODEL_ID, 1, payload, sig1, pubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(replayRes.approved);
        assertEq(replayRes.reasonCode, ReasonCodes.REJECTED_REPLAY_NONCE);

        // 3. Veto de segurança assinado por guardião bloqueia no G1 com SAFETY_VETO.
        bytes32 proposal2 = keccak256("agi-n1-fork-proposal-2");
        bytes32 vetoDigest = safetyPlane.computeVetoDigest(proposal2);
        (uint8 vv, bytes32 vr, bytes32 vs) = vm.sign(GUARDIAN_PK, vetoDigest);
        safetyPlane.recordSafetyVeto(
            proposal2, guardian, abi.encodePacked(vr, vs, vv), ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        bytes32 digest2 = gate.computeMessageHash(proposal2, MODEL_ID, 2, payload);
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(SIGNER_PK, digest2);
        ActionGate.GateResult memory vetoedRes = gate.evaluateAction(
            proposal2,
            MODEL_ID,
            2,
            payload,
            abi.encodePacked(r2, s2, v2),
            pubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assertFalse(vetoedRes.approved);
        assertEq(vetoedRes.reasonCode, ReasonCodes.SAFETY_VETO);
    }
}
