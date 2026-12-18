// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {IOpenACVerifier} from "../src/IOpenACVerifier.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {LeanIMTPlus} from "../src/LeanIMTPlus.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {MockPhase0OpenACVerifier} from "./mocks/MockPhase0OpenACVerifier.sol";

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
        PqStarkVerifierAdapter adapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 16, 16, 4, 32);
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(33));
        inputs[1] = bytes32(uint256(44));

        _assertRejectsWrongScheme(adapter, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, hex"01", inputs);
        _assertRejectsEmptyInputs(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, hex"01");
        _assertRejectsMalformedEnvelope(adapter, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, inputs);

        // Qualquer payload PQ-STARK malformado/forjado falha fechado com REJECTED_INVALID_PROOF.
        (bool ok, bytes32 reason) = adapter.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(PQ_IMAGE_ID, bytes32(uint256(1))), inputs
        );
        assertFalse(ok);
        assertEq(reason, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function _makeIdentityProof(
        bytes32 nullifier,
        bytes32 policyId,
        bytes32 actionHash,
        bytes32 issuerId,
        bytes32 credentialLeaf,
        bytes32 merkleRoot,
        uint64 issuedAt,
        uint64 expiresAt,
        bytes memory proofBytes
    ) internal pure returns (IOpenACVerifier.IdentityProof memory) {
        return IOpenACVerifier.IdentityProof({
            nullifier: nullifier,
            policyId: policyId,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: credentialLeaf,
            merkleRoot: merkleRoot,
            leafIndex: 0,
            merkleSiblings: new bytes32[](0),
            issuedAt: issuedAt,
            expiresAt: expiresAt,
            proof: proofBytes
        });
    }

    /// @dev Suite parametrizada de invariantes fail-closed do contrato `IOpenACVerifier` G0.
    function _assertOpenACContractInvariants(
        IOpenACVerifier verifier,
        bytes32 issuerId,
        bytes32 credentialLeaf,
        bytes32 merkleRoot,
        uint64 nowTs
    ) internal view {
        bytes32 policyId = keccak256("policy.openac.contract.v1");
        bytes32 actionHash = keccak256("action.openac.contract.v1");

        assertTrue(verifier.isKnownRoot(merkleRoot), "raiz registrada deve ser conhecida");
        assertFalse(verifier.isKnownRoot(bytes32(0)), "raiz zero nunca pode ser conhecida");

        // 1. Nullifier zero -> REJECTED_INVALID_IDENTITY_PROOF.
        (bool okZero, bytes32 reasonZero) = verifier.verifyIdentity(
            _makeIdentityProof(
                bytes32(0),
                policyId,
                actionHash,
                issuerId,
                credentialLeaf,
                merkleRoot,
                nowTs,
                nowTs + 300,
                hex"deadbeef"
            ),
            policyId,
            actionHash
        );
        assertFalse(okZero);
        assertEq(reasonZero, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);

        // 2. PolicyId divergente -> REJECTED_IDENTITY_POLICY_MISMATCH.
        (bool okPol, bytes32 reasonPol) = verifier.verifyIdentity(
            _makeIdentityProof(
                keccak256("null-policy"),
                keccak256("other-policy"),
                actionHash,
                issuerId,
                credentialLeaf,
                merkleRoot,
                nowTs,
                nowTs + 300,
                hex"deadbeef"
            ),
            policyId,
            actionHash
        );
        assertFalse(okPol);
        assertEq(reasonPol, ReasonCodes.REJECTED_IDENTITY_POLICY_MISMATCH);

        // 3. TTL expirado -> REJECTED_IDENTITY_EXPIRED.
        (bool okExp, bytes32 reasonExp) = verifier.verifyIdentity(
            _makeIdentityProof(
                keccak256("null-expired"),
                policyId,
                actionHash,
                issuerId,
                credentialLeaf,
                merkleRoot,
                nowTs - 120,
                nowTs - 1,
                hex"deadbeef"
            ),
            policyId,
            actionHash
        );
        assertFalse(okExp);
        assertEq(reasonExp, ReasonCodes.REJECTED_IDENTITY_EXPIRED);

        // 4. Emissor não autorizado -> REJECTED_UNAUTHORIZED_ISSUER.
        (bool okIssuer, bytes32 reasonIssuer) = verifier.verifyIdentity(
            _makeIdentityProof(
                keccak256("null-unauth"),
                policyId,
                actionHash,
                keccak256("issuer.unknown"),
                credentialLeaf,
                merkleRoot,
                nowTs,
                nowTs + 300,
                hex"deadbeef"
            ),
            policyId,
            actionHash
        );
        assertFalse(okIssuer);
        assertEq(reasonIssuer, ReasonCodes.REJECTED_UNAUTHORIZED_ISSUER);

        // 5. Payload malformado -> REJECTED_INVALID_IDENTITY_PROOF (sem reverter).
        (bool okMal, bytes32 reasonMal) = verifier.verifyIdentity(
            _makeIdentityProof(
                keccak256("null-malformed"),
                policyId,
                actionHash,
                issuerId,
                credentialLeaf,
                merkleRoot,
                nowTs,
                nowTs + 300,
                hex"deadbeef"
            ),
            policyId,
            actionHash
        );
        assertFalse(okMal);
        assertEq(reasonMal, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
    }

    function test_openac_verifier_contract_invariants_mock_and_real() public {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        bytes32 issuerId = keccak256("issuer.contract.v1");
        bytes32 leaf = keccak256("cred.contract.0");

        // Simulador Fase 0 isolado em test/mocks/.
        MockPhase0OpenACVerifier mockVerifier = new MockPhase0OpenACVerifier(3600);
        mockVerifier.setIssuer(issuerId, true);
        bytes32 mockRoot = mockVerifier.registerSingleLeaf(issuerId, leaf);
        assertFalse(mockVerifier.isProductionVerifier(), "mock Fase 0 nunca pode declarar isProductionVerifier=true");
        _assertOpenACContractInvariants(mockVerifier, issuerId, leaf, mockRoot, nowTs);

        bytes32 contractPolicy = keccak256("policy.openac.contract.v1");
        bytes32 contractAction = keccak256("action.openac.contract.v1");
        IOpenACVerifier.IdentityProof memory mockPhase0Proof = mockVerifier.buildPhase0IdentityProof(
            keccak256("null-mock-ok"), contractPolicy, contractAction, issuerId, leaf, mockRoot, nowTs, nowTs + 300
        );
        (bool mockOk, bytes32 mockReason) = mockVerifier.verifyIdentity(mockPhase0Proof, contractPolicy, contractAction);
        assertTrue(mockOk);
        assertEq(mockReason, ReasonCodes.APPROVED);

        // Verificador real LeanIMTPlus (produção): declara isProductionVerifier=true e rejeita compromisso Fase 0.
        LeanIMTPlus realVerifier = new LeanIMTPlus(address(this), 3600, 16);
        realVerifier.setIssuer(issuerId, true);
        (, bytes32 realRoot) = realVerifier.registerCredentialLeaf(issuerId, leaf);
        assertTrue(realVerifier.isProductionVerifier(), "LeanIMTPlus de producao deve retornar true");
        _assertOpenACContractInvariants(realVerifier, issuerId, leaf, realRoot, nowTs);

        (bool realPhase0Ok, bytes32 realPhase0Reason) =
            realVerifier.verifyIdentity(mockPhase0Proof, contractPolicy, contractAction);
        assertFalse(realPhase0Ok, "LeanIMTPlus deve rejeitar compromisso Fase 0");
        assertEq(realPhase0Reason, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
    }
}
