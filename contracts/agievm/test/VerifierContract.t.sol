// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";

/// @title VerifierContractTest
/// @notice Suíte parametrizada de contrato `IProofSchemeVerifier` executada sobre os adaptadores
///         BLS12-381 e PQ-STARK (tanto na fase de stub quanto na implementação real).
contract VerifierContractTest is Test {
    bytes32 internal constant BLS_IMAGE_ID = keccak256("arkhe-bls12-381-contract-test-v1");
    bytes32 internal constant PQ_IMAGE_ID = keccak256("arkhe-pq-stark-contract-test-v1");
    uint256 internal constant BN254_R = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 internal constant G2_X1 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 internal constant G2_X2 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 internal constant G2_Y1 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 internal constant G2_Y2 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    function _bn254EcMulG1(uint256 scalar) internal view returns (uint256 x, uint256 y) {
        uint256[3] memory input = [uint256(1), uint256(2), scalar % BN254_R];
        uint256[2] memory out;
        bool ok;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, out, 0x40)
        }
        require(ok, "ecMul failed");
        return (out[0], out[1]);
    }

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
        Bls12381VerifierAdapter adapter = new Bls12381VerifierAdapter(
            BLS_IMAGE_ID, v.alpha1, v.beta2, v.gamma2, v.delta2, Bls12381GoldenVectors.icArray()
        );
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(11));
        inputs[1] = bytes32(uint256(22));

        _assertRejectsWrongScheme(adapter, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, hex"01", inputs);
        _assertRejectsEmptyInputs(adapter, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, hex"01");
        _assertRejectsMalformedEnvelope(adapter, ReasonCodes.PROOF_SCHEME_BLS12_381_GROTH16, inputs);
    }

    function test_pq_stark_adapter_contract_invariants() public {
        (uint256 aX, uint256 aY) = _bn254EcMulG1(2);
        (uint256 ic0X, uint256 ic0Y) = _bn254EcMulG1(3);
        (uint256 ic1X, uint256 ic1Y) = _bn254EcMulG1(5);
        (uint256 ic2X, uint256 ic2Y) = _bn254EcMulG1(7);
        uint256[2][2] memory g2 = [[G2_X1, G2_X2], [G2_Y1, G2_Y2]];
        PqStarkVerifierAdapter adapter =
            new PqStarkVerifierAdapter(PQ_IMAGE_ID, [aX, aY], g2, g2, g2, [[ic0X, ic0Y], [ic1X, ic1Y], [ic2X, ic2Y]]);
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(33));
        inputs[1] = bytes32(uint256(44));

        _assertRejectsWrongScheme(adapter, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, hex"01", inputs);
        _assertRejectsEmptyInputs(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, hex"01");
        _assertRejectsMalformedEnvelope(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, inputs);

        // Qualquer payload PQ-STARK malformado falha fechado com motivo canônico.
        (bool ok, bytes32 reason) = adapter.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(PQ_IMAGE_ID, bytes32(uint256(1))), inputs
        );
        assertFalse(ok);
        assertTrue(
            reason == ReasonCodes.REJECTED_INVALID_PROOF || reason == ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME,
            "motivo de rejeicao deve ser canonico"
        );
    }
}
