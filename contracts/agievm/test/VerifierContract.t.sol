// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {Bls12381VerifierAdapter} from "../src/Bls12381VerifierAdapter.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {IOpenACVerifier} from "../src/IOpenACVerifier.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {LeanIMTPlus} from "../src/LeanIMTPlus.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {MockPhase0OpenACVerifier} from "./mocks/MockPhase0OpenACVerifier.sol";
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
        PqStarkVerifierAdapter unconfigured = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(0));
        bytes32[] memory inputs = new bytes32[](2);
        inputs[0] = bytes32(uint256(33));
        inputs[1] = bytes32(uint256(44));

        _assertRejectsWrongScheme(unconfigured, ReasonCodes.PROOF_SCHEME_BN254_GROTH16, hex"01", inputs);
        _assertRejectsEmptyInputs(unconfigured, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, hex"01");
        _assertRejectsMalformedEnvelope(unconfigured, ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, inputs);

        // Sem verificador externo configurado, qualquer payload falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        (bool okUnconf, bytes32 reasonUnconf) = unconfigured.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(PQ_IMAGE_ID, bytes32(uint256(1))), inputs
        );
        assertFalse(okUnconf);
        assertEq(reasonUnconf, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);

        // Com verificador externo configurado, qualquer payload malformado/forjado falha fechado com REJECTED_INVALID_PROOF.
        MockWinterfellStarkVerifier externalVerifier = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, 127);
        PqStarkVerifierAdapter adapter =
            new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(externalVerifier));
        (bool ok, bytes32 reason) = adapter.verifyProofEnvelope(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, abi.encode(PQ_IMAGE_ID, bytes32(uint256(1))), inputs
        );
        assertFalse(ok);
        assertEq(reason, ReasonCodes.REJECTED_INVALID_PROOF);
    }

    function _assertOpenACContractInvariants(
        IOpenACVerifier openAcVerifier,
        bytes32 issuerId,
        bytes32 leaf,
        bytes32 root,
        bool expectedProduction
    ) internal {
        vm.warp(1_800_000_000);
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        bytes32 policyId = keccak256("openac-contract-policy-v1");
        bytes32 actionHash = keccak256("openac-contract-action-v1");

        assertEq(
            openAcVerifier.isProductionVerifier(), expectedProduction, "flag isProductionVerifier deve corresponder"
        );
        assertTrue(openAcVerifier.isKnownRoot(root), "raiz registrada deve ser conhecida");
        assertEq(openAcVerifier.currentRoot(), root, "raiz atual deve coincidir");

        IOpenACVerifier.IdentityProof memory baseProof = IOpenACVerifier.IdentityProof({
            nullifier: keccak256("openac-contract-nullifier-1"),
            policyId: policyId,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: leaf,
            merkleRoot: root,
            leafIndex: 0,
            merkleSiblings: new bytes32[](0),
            issuedAt: nowTs,
            expiresAt: nowTs + 300,
            proof: hex"deadbeef"
        });

        // Prova malformada falha fechado com REJECTED_INVALID_IDENTITY_PROOF.
        (bool okMalformed, bytes32 reasonMalformed) = openAcVerifier.verifyIdentity(baseProof, policyId, actionHash);
        assertFalse(okMalformed, "prova malformada deve falhar fechado");
        assertEq(reasonMalformed, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);

        // Divergência de política falha fechado com REJECTED_IDENTITY_POLICY_MISMATCH.
        (bool okPolicy, bytes32 reasonPolicy) =
            openAcVerifier.verifyIdentity(baseProof, keccak256("other-policy"), actionHash);
        assertFalse(okPolicy, "politica divergente deve falhar fechado");
        assertEq(reasonPolicy, ReasonCodes.REJECTED_IDENTITY_POLICY_MISMATCH);

        // TTL expirado falha fechado com REJECTED_IDENTITY_EXPIRED.
        IOpenACVerifier.IdentityProof memory expiredProof = baseProof;
        expiredProof.issuedAt = nowTs - 600;
        expiredProof.expiresAt = nowTs - 1;
        (bool okExpired, bytes32 reasonExpired) = openAcVerifier.verifyIdentity(expiredProof, policyId, actionHash);
        assertFalse(okExpired, "prova expirada deve falhar fechado");
        assertEq(reasonExpired, ReasonCodes.REJECTED_IDENTITY_EXPIRED);

        // Nullifier zero falha fechado com REJECTED_INVALID_IDENTITY_PROOF.
        IOpenACVerifier.IdentityProof memory zeroNullifierProof = baseProof;
        zeroNullifierProof.nullifier = bytes32(0);
        (bool okZero, bytes32 reasonZero) = openAcVerifier.verifyIdentity(zeroNullifierProof, policyId, actionHash);
        assertFalse(okZero, "nullifier zero deve falhar fechado");
        assertEq(reasonZero, ReasonCodes.REJECTED_INVALID_IDENTITY_PROOF);
    }

    function test_openac_lean_imt_plus_contract_invariants() public {
        ECDSAVerifier ecdsaVerifier = new ECDSAVerifier();
        LeanIMTPlus leanImt = new LeanIMTPlus(address(this), 3600, 16);
        assertFalse(leanImt.isProductionVerifier(), "sem signatureVerifier deve retornar false");

        leanImt.setSignatureVerifier(ecdsaVerifier);
        bytes32 issuerId = keccak256("issuer.contract.v1");
        bytes32 leaf = keccak256("cred.contract.0");
        uint256 holderPk = 0xA11CE;
        address holder = vm.addr(holderPk);
        leanImt.setIssuer(issuerId, true);
        (, bytes32 root) = leanImt.registerHolderCredentialLeaf(issuerId, leaf, holder);

        _assertOpenACContractInvariants(leanImt, issuerId, leaf, root, true);

        // Prova assinada pelo titular vinculado deve ser aprovada.
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        bytes32 policyId = keccak256("openac-contract-policy-v1");
        bytes32 actionHash = keccak256("openac-contract-action-v1");
        bytes32 nullifier = keccak256("openac-contract-valid-nullifier");
        bytes32 digest = leanImt.computeIdentityProofDigest(
            nullifier, policyId, actionHash, issuerId, leaf, root, nowTs, nowTs + 300
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(holderPk, digest);
        IOpenACVerifier.IdentityProof memory validProof = IOpenACVerifier.IdentityProof({
            nullifier: nullifier,
            policyId: policyId,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: leaf,
            merkleRoot: root,
            leafIndex: 0,
            merkleSiblings: new bytes32[](0),
            issuedAt: nowTs,
            expiresAt: nowTs + 300,
            proof: abi.encode(ReasonCodes.SCHEME_ECDSA_SECP256K1, abi.encodePacked(holder), abi.encodePacked(r, s, v))
        });
        (bool okValid, bytes32 reasonValid) = leanImt.verifyIdentity(validProof, policyId, actionHash);
        assertTrue(okValid, "prova assinada pelo titular deve aprovar");
        assertEq(reasonValid, ReasonCodes.APPROVED);
    }

    function test_openac_mock_phase0_contract_invariants() public {
        MockPhase0OpenACVerifier mockPhase0 = new MockPhase0OpenACVerifier(3600);
        bytes32 issuerId = keccak256("issuer.mock.phase0.v1");
        bytes32 leaf = keccak256("cred.mock.phase0.0");
        mockPhase0.setIssuer(issuerId, true);
        (, bytes32 root) = mockPhase0.registerCredentialLeaf(issuerId, leaf);

        _assertOpenACContractInvariants(mockPhase0, issuerId, leaf, root, false);

        // No simulador isolado Fase 0, o compromisso público é aceito apenas no mock (nunca em produção).
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        bytes32 policyId = keccak256("openac-contract-policy-v1");
        bytes32 actionHash = keccak256("openac-contract-action-v1");
        bytes32 nullifier = keccak256("openac-mock-valid-nullifier");
        bytes32 commitment = mockPhase0.computePhase0ProofCommitment(
            nullifier, policyId, actionHash, issuerId, leaf, root, nowTs, nowTs + 300
        );
        IOpenACVerifier.IdentityProof memory mockProof = IOpenACVerifier.IdentityProof({
            nullifier: nullifier,
            policyId: policyId,
            actionHash: actionHash,
            issuerId: issuerId,
            credentialLeaf: leaf,
            merkleRoot: root,
            leafIndex: 0,
            merkleSiblings: new bytes32[](0),
            issuedAt: nowTs,
            expiresAt: nowTs + 300,
            proof: abi.encode(commitment)
        });
        (bool okMock, bytes32 reasonMock) = mockPhase0.verifyIdentity(mockProof, policyId, actionHash);
        assertTrue(okMock, "simulador Fase 0 deve aceitar compromisso de teste");
        assertEq(reasonMock, ReasonCodes.APPROVED);
    }
}
