// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {ModelRegistry} from "../src/ModelRegistry.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

/// @title QuarantineForgeableVerifiers
/// @notice Script de migração emergencial de governança EVM para revogar os esquemas forjáveis
///         `PROOF_SCHEME_BLS12_381_GROTH16` e `PROOF_SCHEME_PQ_STARK_HASH` em `ModelRegistry`
///         e remover seus adaptadores de `ProofSchemeRouter`, preservando `PROOF_SCHEME_BN254_GROTH16`.
contract QuarantineForgeableVerifiers is Script {
    error ZeroAddress();

    /// @notice Executa a quarentena via broadcast usando variáveis de ambiente
    ///         `MODEL_REGISTRY` e `PROOF_SCHEME_ROUTER`.
    function run() external {
        address modelRegistryAddr = vm.envAddress("MODEL_REGISTRY");
        address proofSchemeRouterAddr = vm.envAddress("PROOF_SCHEME_ROUTER");
        run(modelRegistryAddr, proofSchemeRouterAddr);
    }

    /// @notice Executa a quarentena via broadcast para os contratos informados.
    function run(address modelRegistryAddr, address proofSchemeRouterAddr) public {
        if (modelRegistryAddr == address(0) || proofSchemeRouterAddr == address(0)) {
            revert ZeroAddress();
        }
        vm.startBroadcast();
        quarantine(ModelRegistry(modelRegistryAddr), ProofSchemeRouter(proofSchemeRouterAddr));
        vm.stopBroadcast();
    }

    /// @notice Executa a quarentena seletiva de `PROOF_SCHEME_PQ_STARK_HASH` via broadcast usando
    ///         variáveis de ambiente `MODEL_REGISTRY` e `PROOF_SCHEME_ROUTER`.
    function runPqStark() external {
        address modelRegistryAddr = vm.envAddress("MODEL_REGISTRY");
        address proofSchemeRouterAddr = vm.envAddress("PROOF_SCHEME_ROUTER");
        runPqStark(modelRegistryAddr, proofSchemeRouterAddr);
    }

    /// @notice Executa a quarentena seletiva de `PROOF_SCHEME_PQ_STARK_HASH` via broadcast
    ///         para os contratos informados, preservando BN254 e BLS12-381.
    function runPqStark(address modelRegistryAddr, address proofSchemeRouterAddr) public {
        if (modelRegistryAddr == address(0) || proofSchemeRouterAddr == address(0)) {
            revert ZeroAddress();
        }
        vm.startBroadcast();
        quarantinePqStark(ModelRegistry(modelRegistryAddr), ProofSchemeRouter(proofSchemeRouterAddr));
        vm.stopBroadcast();
    }

    /// @notice Revoga `PROOF_SCHEME_BLS12_381_GROTH16` e `PROOF_SCHEME_PQ_STARK_HASH` no registro
    ///         de modelos e remove seus verificadores do roteador, sem afetar BN254 Groth16.
    function quarantine(ModelRegistry modelRegistry, ProofSchemeRouter proofSchemeRouter) public {
        _revokeIfActiveOrDeprecated(modelRegistry, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        _revokeIfActiveOrDeprecated(modelRegistry, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);

        proofSchemeRouter.removeSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16);
        proofSchemeRouter.removeSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
    }

    /// @notice Revoga exclusivamente `PROOF_SCHEME_PQ_STARK_HASH` em `ModelRegistry` e remove seu
    ///         adaptador de `ProofSchemeRouter`, mantendo `PROOF_SCHEME_BN254_GROTH16` e
    ///         `PROOF_SCHEME_BLS12_381_GROTH16` operacionais.
    function quarantinePqStark(ModelRegistry modelRegistry, ProofSchemeRouter proofSchemeRouter) public {
        _revokeIfActiveOrDeprecated(modelRegistry, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
        proofSchemeRouter.removeSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH);
    }

    function _revokeIfActiveOrDeprecated(ModelRegistry modelRegistry, bytes32 proofSchemeId) internal {
        ModelRegistry.ProofSchemePolicy memory policy = modelRegistry.getProofSchemePolicy(proofSchemeId);
        if (
            policy.status == ModelRegistry.ProofSchemeStatus.ACTIVE
                || policy.status == ModelRegistry.ProofSchemeStatus.DEPRECATED
        ) {
            modelRegistry.revokeProofScheme(proofSchemeId);
        }
    }
}
