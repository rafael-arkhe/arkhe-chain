// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

/// @title DeployProofSchemeAdapters
/// @notice Script Foundry para implantar e registrar `Bls12381VerifierAdapter` e `PqStarkVerifierAdapter`
///         com chaves de verificação imutáveis fixadas (fail-closed contra chaves zeradas ou inválidas).
contract DeployProofSchemeAdapters is Script {
    struct Bls12381VkConfig {
        bytes32 pinnedImageId;
        bytes alpha1;
        bytes beta2;
        bytes gamma2;
        bytes delta2;
        bytes[] ic;
    }

    struct PqStarkConfig {
        address governance;
        bytes32 pinnedImageId;
        uint32 traceLength;
        uint32 blowupFactor;
        uint8 minFriLayers;
        uint8 minQueries;
    }

    /// @notice Parâmetros canônicos PQ-STARK EVM (>= 96 bits de solidez conjecturada: 32 * (log2(16) - 1) = 96).
    uint32 public constant DEFAULT_PQ_TRACE_LENGTH = 16;
    uint32 public constant DEFAULT_PQ_BLOWUP_FACTOR = 16;
    uint8 public constant DEFAULT_PQ_MIN_FRI_LAYERS = 4;
    uint8 public constant DEFAULT_PQ_MIN_QUERIES = 32;

    function defaultPqStarkConfig(address governance, bytes32 pinnedImageId)
        external
        pure
        returns (PqStarkConfig memory)
    {
        return PqStarkConfig({
            governance: governance,
            pinnedImageId: pinnedImageId,
            traceLength: DEFAULT_PQ_TRACE_LENGTH,
            blowupFactor: DEFAULT_PQ_BLOWUP_FACTOR,
            minFriLayers: DEFAULT_PQ_MIN_FRI_LAYERS,
            minQueries: DEFAULT_PQ_MIN_QUERIES
        });
    }

    function run(ProofSchemeRouter router, Bls12381VkConfig calldata blsVk, PqStarkConfig calldata pqCfg)
        external
        returns (Bls12381VerifierAdapter blsAdapter, PqStarkVerifierAdapter pqAdapter)
    {
        vm.startBroadcast();

        blsAdapter = new Bls12381VerifierAdapter(
            blsVk.pinnedImageId, blsVk.alpha1, blsVk.beta2, blsVk.gamma2, blsVk.delta2, blsVk.ic
        );
        pqAdapter = new PqStarkVerifierAdapter(
            pqCfg.governance,
            pqCfg.pinnedImageId,
            pqCfg.traceLength,
            pqCfg.blowupFactor,
            pqCfg.minFriLayers,
            pqCfg.minQueries
        );

        if (address(router) != address(0)) {
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        }

        vm.stopBroadcast();
    }
}
