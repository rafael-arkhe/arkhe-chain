// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";

/// @title VerifierContractTest
/// @notice Testes parametrizados de contrato `IProofSchemeVerifier` executados contra
///         os adaptadores nativos BLS12-381 (EIP-2537) e PQ-STARK/FRI (invariantes fail-closed).
contract VerifierContractTest is Test {
    bytes32 internal constant TEST_IMAGE_ID = keccak256("arkhe-contract-test-image-v1");

    function _assertVerifierFailClosedContract(
        IProofSchemeVerifier verifier,
        bytes32 expectedSchemeId,
        bytes32 wrongSchemeId
    ) internal view {
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(7));
        inputs[1] = bytes32(uint256(11));

        // 1. Esquema divergente falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        (bool okWrong, bytes32 reasonWrong) = verifier.verifyProofEnvelope(wrongSchemeId, hex"deadbeef", inputs);
        assertFalse(okWrong, "esquema divergente nao pode ser aprovado");
        assertEq(reasonWrong, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // 2. Envelope vazio falha fechado com REJECTED_INVALID_PROOF.
        (bool okEmpty, bytes32 reasonEmpty) = verifier.verifyProofEnvelope(expectedSchemeId, "", inputs);
        assertFalse(okEmpty, "envelope vazio nao pode ser aprovado");
        assertEq(reasonEmpty, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Entradas publicas vazias falham fechado com REJECTED_INVALID_PROOF.
        bytes32[] memory noInputs = new bytes32[](0);
        (bool okNoInputs, bytes32 reasonNoInputs) =
            verifier.verifyProofEnvelope(expectedSchemeId, new bytes(256), noInputs);
        assertFalse(okNoInputs, "entradas publicas vazias nao podem ser aprovadas");
        assertEq(reasonNoInputs, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. Envelope truncado/malformado falha fechado.
        (bool okShort, bytes32 reasonShort) = verifier.verifyProofEnvelope(expectedSchemeId, hex"01020304", inputs);
        assertFalse(okShort, "envelope truncado nao pode ser aprovado");
        assertEq(reasonShort, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function test_bls12381_adapter_fail_closed_contract() public {
        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        Bls12381VerifierAdapter adapter = new Bls12381VerifierAdapter(
            TEST_IMAGE_ID, v.alpha1, v.beta2, v.gamma2, v.delta2, Bls12381GoldenVectors.icArray()
        );
        _assertVerifierFailClosedContract(
            adapter, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH
        );
    }

    function test_pq_stark_adapter_fail_closed_contract() public {
        PqStarkVerifierAdapter adapter = new PqStarkVerifierAdapter(TEST_IMAGE_ID, 3);
        _assertVerifierFailClosedContract(
            adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16
        );
    }
}
