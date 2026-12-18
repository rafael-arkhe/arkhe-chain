// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {MockWinterfellStarkVerifier} from "./mocks/MockWinterfellStarkVerifier.sol";

/// @title VerifierContractTest
/// @notice Suíte parametrizada de contrato `IProofSchemeVerifier` executada sobre os adaptadores
///         BLS12-381 e PQ-STARK (tanto na fase de stub quanto na implementação real).
contract VerifierContractTest is Test {
    bytes32 internal constant BLS_IMAGE_ID = keccak256("arkhe-bls12-381-contract-test-v1");
    bytes32 internal constant PQ_IMAGE_ID = keccak256("arkhe-pq-stark-contract-test-v1");

    function _assertRejectsWrongScheme(
        IProofSchemeVerifier verifier,
        bytes32 wrongScheme,
        bytes memory envelope,
        bytes32[] memory inputs
    ) internal view {
        (bool ok, bytes32 reason) = verifier.verifyProofEnvelope(wrongScheme, envelope, inputs);
        assertFalse(ok, "esquema divergente deve ser rejeitado");
        assertEq(reason, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function _assertRejectsEmptyInputs(IProofSchemeVerifier verifier, bytes32 scheme, bytes memory envelope)
        internal
        view
    {
        bytes32[] memory emptyInputs = new bytes32[](0);
        (bool ok, bytes32 reason) = verifier.verifyProofEnvelope(scheme, envelope, emptyInputs);
        assertFalse(ok, "entradas publicas vazias devem falhar fechado");
        assertTrue(
            reason == ReasonCodes.REJECTED_INVALID_PROOF || reason == ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME,
            "motivo de rejeicao deve ser canonico"
        );
    }

    function _assertRejectsMalformedEnvelope(IProofSchemeVerifier verifier, bytes32 scheme, bytes32[] memory inputs)
        internal
        view
    {
        (bool ok, bytes32 reason) = verifier.verifyProofEnvelope(scheme, hex"deadbeef", inputs);
        assertFalse(ok, "envelope malformado deve falhar fechado");
        assertTrue(
            reason == ReasonCodes.REJECTED_INVALID_PROOF || reason == ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME,
            "motivo de rejeicao deve ser canonico"
        );
    }

    function test_bls12381_adapter_contract_invariants() public {
        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        uint256[4][] memory icRaw = Bls12381GoldenVectors.icArray();
        bytes[] memory icBytes = new bytes[](icRaw.length);
        for (uint256 i = 0; i < icRaw.length; i++) {
            icBytes[i] = abi.encodePacked(icRaw[i]);
        }
        Bls12381VerifierAdapter adapter = new Bls12381VerifierAdapter(
            BLS_IMAGE_ID,
            abi.encodePacked(v.alpha1),
            abi.encodePacked(v.beta2),
            abi.encodePacked(v.gamma2),
            abi.encodePacked(v.delta2),
            icBytes
        );
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(11));
        inputs[1] = bytes32(uint256(22));

        _assertRejectsWrongScheme(adapter, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, hex"01", inputs);
        _assertRejectsEmptyInputs(adapter, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, hex"01");
        _assertRejectsMalformedEnvelope(adapter, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, inputs);
    }

    function test_pq_stark_adapter_contract_invariants() public {
        PqStarkVerifierAdapter adapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(0));
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(33));
        inputs[1] = bytes32(uint256(44));

        _assertRejectsWrongScheme(adapter, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, hex"01", inputs);
        _assertRejectsEmptyInputs(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, hex"01");
        _assertRejectsMalformedEnvelope(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, inputs);

        // Sem verificador externo configurado, qualquer payload falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        (bool ok, bytes32 reason) = adapter.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(PQ_IMAGE_ID, bytes32(uint256(1))), inputs
        );
        assertFalse(ok);
        assertEq(reason, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Com verificador externo Winterfell configurado, payloads não registrados falham fechado com REJECTED_INVALID_PROOF.
        MockWinterfellStarkVerifier mockWinterfell = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, 127);
        adapter.setExternalVerifier(address(mockWinterfell));
        _assertRejectsEmptyInputs(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, hex"01");
        _assertRejectsMalformedEnvelope(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, inputs);
        (bool okForged, bytes32 reasonForged) = adapter.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encodePacked(PQ_IMAGE_ID, bytes16(uint128(1))), inputs
        );
        assertFalse(okForged);
        assertEq(reasonForged, ReasonCodes.REJECTED_INVALID_PROOF);
    }
}
