// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Script} from "forge-std/Script.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

/// @title DeployProofSchemeAdapters
/// @notice Script Foundry para implantar e registrar `Bls12381VerifierAdapter` com chave de
///         verificação imutável fixada e, somente quando houver verificador externo Winterfell
///         auditado configurado (`externalVerifier != address(0)`), implantar e registrar
///         `PqStarkVerifierAdapter` em modo fail-closed.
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
        uint32 minSecurityBits;
        address externalVerifier;
    }

    /// @notice Piso mínimo canônico de segurança conjecturada para o verificador externo Winterfell.
    uint32 public constant DEFAULT_PQ_MIN_SECURITY_BITS = 96;

    function defaultPqStarkConfig(address governance, bytes32 pinnedImageId)
        external
        pure
        returns (PqStarkConfig memory)
    {
        return PqStarkConfig({
            governance: governance,
            pinnedImageId: pinnedImageId,
            minSecurityBits: DEFAULT_PQ_MIN_SECURITY_BITS,
            externalVerifier: address(0)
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

        if (pqCfg.externalVerifier != address(0)) {
            pqAdapter = new PqStarkVerifierAdapter(
                pqCfg.governance, pqCfg.pinnedImageId, pqCfg.minSecurityBits, pqCfg.externalVerifier
            );
        }

        if (address(router) != address(0)) {
            router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, address(blsAdapter));
            if (address(pqAdapter) != address(0)) {
                router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
            }
        }

        vm.stopBroadcast();
    }
}
