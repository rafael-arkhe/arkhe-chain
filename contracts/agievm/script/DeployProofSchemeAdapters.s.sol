// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

/// @title DeployProofSchemeAdapters
/// @notice Script Foundry para implantar e registrar `Bls12381VerifierAdapter` e `PqStarkVerifierAdapter`
///         com chaves de verificação imutáveis fixadas (fail-closed contra chaves zeradas, inválidas
///         ou verificadores mock em redes não-locais).
contract DeployProofSchemeAdapters is Script {
    uint256 private constant ANVIL_CHAIN_ID = 31337;
    uint256 private constant HARDHAT_CHAIN_ID = 1337;

    error MissingExternalWinterfellVerifier(uint256 chainId);
    error MockVerifierForbiddenOnNonLocalNetwork(address verifier, uint256 chainId);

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
        uint32 minSecurityBits;
        address externalVerifier;
    }

    function run(ProofSchemeRouter router, Bls12381VkConfig calldata blsVk, PqStarkConfig calldata pqCfg)
        external
        returns (Bls12381VerifierAdapter blsAdapter, PqStarkVerifierAdapter pqAdapter)
    {
        bool isLocalNetwork = block.chainid == ANVIL_CHAIN_ID || block.chainid == HARDHAT_CHAIN_ID;
        if (!isLocalNetwork) {
            if (pqCfg.externalVerifier == address(0)) {
                revert MissingExternalWinterfellVerifier(block.chainid);
            }
            if (_isTestOnlyMock(pqCfg.externalVerifier)) {
                revert MockVerifierForbiddenOnNonLocalNetwork(pqCfg.externalVerifier, block.chainid);
            }
        }

        vm.startBroadcast();

        blsAdapter = new Bls12381VerifierAdapter(
            blsVk.pinnedImageId, blsVk.alpha1, blsVk.beta2, blsVk.gamma2, blsVk.delta2, blsVk.ic
        );
        pqAdapter = new PqStarkVerifierAdapter(
            pqCfg.governance, pqCfg.pinnedImageId, pqCfg.minSecurityBits, pqCfg.externalVerifier
        );

        if (address(router) != address(0)) {
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
            if (!isLocalNetwork || pqCfg.externalVerifier != address(0)) {
                router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
            }
        }

        vm.stopBroadcast();
    }

    function _isTestOnlyMock(address verifier) internal view returns (bool) {
        (bool ok, bytes memory ret) = verifier.staticcall(abi.encodeWithSignature("IS_TEST_ONLY_MOCK()"));
        if (!ok || ret.length < 32) {
            return false;
        }
        return abi.decode(ret, (bool));
    }
}
