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
        uint256[4] alpha1;
        uint256[8] beta2;
        uint256[8] gamma2;
        uint256[8] delta2;
        uint256[4][] ic;
    }

    struct PqStarkConfig {
        bytes32 pinnedImageId;
        uint8 minFriLayers;
    }

    function run(ProofSchemeRouter router, Bls12381VkConfig calldata blsVk, PqStarkConfig calldata pqCfg)
        external
        returns (Bls12381VerifierAdapter blsAdapter, PqStarkVerifierAdapter pqAdapter)
    {
        vm.startBroadcast();

        blsAdapter = new Bls12381VerifierAdapter(
            blsVk.pinnedImageId, blsVk.alpha1, blsVk.beta2, blsVk.gamma2, blsVk.delta2, blsVk.ic
        );
        pqAdapter = new PqStarkVerifierAdapter(pqCfg.pinnedImageId, pqCfg.minFriLayers);

        if (address(router) != address(0)) {
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        }

        vm.stopBroadcast();
    }
}
