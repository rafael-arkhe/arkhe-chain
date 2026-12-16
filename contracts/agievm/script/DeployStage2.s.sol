// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IEd25519Verifier} from "../src/IEd25519Verifier.sol";
import {IL2NormVerifier, MetacognitiveGate} from "../src/MetacognitiveGate.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";

interface VmDeployStage2 {
    function startBroadcast(uint256 privateKey) external;
    function stopBroadcast() external;
}

/// @title DeployStage2
/// @notice Script Foundry de deploy do Stage 2 (MetacognitiveGate + ModelRegistry) vinculando
///         `MetacognitiveGate.l2Verifier` estritamente ao endereço do coprocessador Stylus de produção
///         (`StylusMetacognitiveGate`), sem qualquer importação de mocks de teste.
contract DeployStage2 {
    VmDeployStage2 private constant vm = VmDeployStage2(address(uint160(uint256(keccak256("hevm cheat code")))));

    // Chave padrão da conta #0 do Anvil (uso exclusivo em desenvolvimento local).
    uint256 internal constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    error ZeroStylusVerifierAddress();
    error ZeroAuthorityAddress();
    error EmptyAuthorizedSigners();

    function run(
        address stylusEd25519Verifier,
        address stylusMetacognitiveGate,
        bytes32 initialModelHash,
        address daodaoAuthority,
        address agentsDaoAuthority,
        bytes[] calldata authorizedSigners
    ) external returns (ModelRegistry registry, MetacognitiveGate gate) {
        if (stylusEd25519Verifier == address(0) || stylusMetacognitiveGate == address(0)) {
            revert ZeroStylusVerifierAddress();
        }
        if (daodaoAuthority == address(0) || agentsDaoAuthority == address(0)) {
            revert ZeroAuthorityAddress();
        }
        if (authorizedSigners.length == 0) {
            revert EmptyAuthorizedSigners();
        }

        vm.startBroadcast(ANVIL_DEFAULT_PK);

        registry = new ModelRegistry();

        MetacognitiveGate.GatePolicy memory policy = MetacognitiveGate.GatePolicy({
            maxDeltaNorm: 5_000_000,
            maxBudgetRatio: 800_000,
            maxForgettingTolerance: 150_000,
            maxCumulativeDeltaNorm: 10_000_000,
            deltaTolerance: 1
        });

        string[] memory allowedScopes = new string[](1);
        allowedScopes[0] = "lifelong_projector.encoder";

        // Vincula `l2Verifier` diretamente ao endereço de produção do StylusMetacognitiveGate.
        gate = new MetacognitiveGate(
            IEd25519Verifier(stylusEd25519Verifier),
            IL2NormVerifier(stylusMetacognitiveGate),
            registry,
            policy,
            allowedScopes,
            authorizedSigners,
            initialModelHash,
            daodaoAuthority,
            agentsDaoAuthority
        );
        registry.setGateAdapter(address(gate));

        vm.stopBroadcast();
    }
}
