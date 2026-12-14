// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AegisPolicyRegistry} from "../src/AegisPolicyRegistry.sol";
import {AegisSafetyPlane} from "../src/AegisSafetyPlane.sol";
import {ECDSAVerifier} from "../src/ECDSAVerifier.sol";
import {ISafetyPlane} from "../src/ISafetyPlane.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SafetyPlane} from "../src/SafetyPlane.sol";
import {SafetyPlaneStub} from "./mocks/SafetyPlaneStub.sol";

/// @title SafetyPlaneVetoHashContractTest
/// @notice Teste de contrato parametrizado da superfície v1.5 de veto assinado (`vetoHash`) em `ISafetyPlane`.
/// @dev Valida que `SafetyPlane`, `SafetyPlaneStub` e `AegisSafetyPlane` satisfazem o contrato `ISafetyPlane`
///      expondo `recordSignedSafetyVeto`, `getSignedSafetyVeto` e `SignedSafetyVeto.vetoHash` com semântica
///      append-only irreversível.
contract SafetyPlaneVetoHashContractTest is Test {
    uint256 private constant GUARDIAN_PK = 0xC0DE;
    bytes32 private constant POLICY_ID = keccak256("policy-veto-hash-contract-v1.5");
    bytes32 private constant POLICY_HASH = keccak256("aegis-policy-document-v1.5");
    bytes32 private constant MODEL_ID = keccak256("agievm-contract-test-model@1.0.0");
    bytes32 private constant SIGNER_KEY = keccak256("contract-test-signer-key");
    bytes32 private constant PROPOSAL_EXPLICIT = keccak256("proposal-signed-veto-explicit-reason");
    bytes32 private constant PROPOSAL_DEFAULT = keccak256("proposal-signed-veto-default-reason");
    bytes32 private constant CUSTOM_REASON = keccak256("SAFETY_VETO_CRITICAL_POLICY");

    address private guardian;
    bytes private guardianPubkey;

    SafetyPlane private prodPlane;
    SafetyPlaneStub private stubPlane;
    AegisSafetyPlane private aegisPlane;

    function setUp() public {
        vm.warp(1_700_000_000);
        guardian = vm.addr(GUARDIAN_PK);
        guardianPubkey = abi.encodePacked(guardian);

        // 1. SafetyPlane (Stage 3 produção com ECDSAVerifier real)
        AegisPolicyRegistry policyRegistry = new AegisPolicyRegistry();
        policyRegistry.registerPolicy(
            POLICY_ID,
            MODEL_ID,
            AegisPolicyRegistry.RiskLevel.LOW,
            keccak256("scope-veto-hash-contract"),
            uint64(block.timestamp + 3600),
            POLICY_HASH
        );
        ECDSAVerifier ecdsaVerifier = new ECDSAVerifier();
        prodPlane = new SafetyPlane(policyRegistry);
        prodPlane.setActivePolicy(POLICY_ID, 1);
        prodPlane.setModelAllowed(MODEL_ID, true);
        prodPlane.setGuardian(guardian, true);
        prodPlane.setSignatureVerifier(ecdsaVerifier);

        // 2. SafetyPlaneStub (Stage 0)
        stubPlane = new SafetyPlaneStub();

        // 3. AegisSafetyPlane (Stage 3 unificado)
        aegisPlane = new AegisSafetyPlane(
            guardian,
            POLICY_HASH,
            60,
            10,
            5,
            2,
            true,
            false
        );
        aegisPlane.setModelAllowed(MODEL_ID, true);
    }

    function _expectedVetoHash(address planeAddr, bytes32 proposalHash, bytes32 reasonCode)
        internal
        view
        returns (bytes32)
    {
        bytes32 effectiveReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        return keccak256(
            abi.encode("SAFETY_VETO", block.chainid, planeAddr, proposalHash, effectiveReason)
        );
    }

    function _signVetoDigest(address planeAddr, bytes32 proposalHash, bytes32 reasonCode)
        internal
        view
        returns (bytes memory)
    {
        bytes32 digest = _expectedVetoHash(planeAddr, proposalHash, reasonCode);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(GUARDIAN_PK, digest);
        return abi.encodePacked(r, s, v);
    }

    /// @dev Executa a bateria parametrizada estritamente através da interface `ISafetyPlane`.
    function _assertVetoHashContract(
        ISafetyPlane plane,
        address caller,
        bytes32 proposalHash,
        bytes32 reasonCode
    ) internal {
        // 1. Antes do veto: registro inativo e vetoHash zerado.
        ISafetyPlane.SignedSafetyVeto memory beforeVeto = plane.getSignedSafetyVeto(proposalHash);
        assertFalse(beforeVeto.active, "proposta sem veto nao pode estar ativa");
        assertEq(beforeVeto.vetoHash, bytes32(0), "vetoHash inicial deve ser zero");

        // 2. Grava veto assinado via ISafetyPlane.recordSignedSafetyVeto.
        bytes memory sig = _signVetoDigest(address(plane), proposalHash, reasonCode);
        bytes32 expectedReason = reasonCode == bytes32(0) ? ReasonCodes.SAFETY_VETO : reasonCode;
        bytes32 expectedHash = _expectedVetoHash(address(plane), proposalHash, reasonCode);

        vm.prank(caller);
        bytes32 returnedVetoHash = plane.recordSignedSafetyVeto(
            proposalHash, reasonCode, sig, guardianPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );

        assertTrue(returnedVetoHash != bytes32(0), "vetoHash retornado nao pode ser zero");
        assertEq(returnedVetoHash, expectedHash, "vetoHash deve corresponder ao digest canonico");

        // 3. Leitura via ISafetyPlane.getSignedSafetyVeto expõe vetoHash e metadados corretos.
        ISafetyPlane.SignedSafetyVeto memory stored = plane.getSignedSafetyVeto(proposalHash);
        assertTrue(stored.active, "veto gravado deve estar ativo");
        assertEq(stored.vetoHash, returnedVetoHash, "stored.vetoHash deve bater com o retorno");
        assertTrue(stored.guardian != address(0), "guardian deve ser nao nulo");
        assertEq(stored.reasonCode, expectedReason, "reasonCode armazenado divergente");
        assertEq(
            stored.signatureScheme,
            ReasonCodes.SCHEME_ECDSA_SECP256K1,
            "signatureScheme armazenado divergente"
        );
        assertEq(keccak256(stored.signature), keccak256(sig), "assinatura armazenada divergente");
        assertEq(stored.recordedAt, uint64(block.timestamp), "recordedAt divergente");

        // 4. isActionAllowed e evaluateAction devem bloquear com ReasonCodes.SAFETY_VETO.
        (bool allowedView, bytes32 reasonView) = plane.isActionAllowed(proposalHash, MODEL_ID);
        assertFalse(allowedView, "isActionAllowed deve bloquear proposta vetada");
        assertEq(reasonView, ReasonCodes.SAFETY_VETO, "isActionAllowed deve retornar SAFETY_VETO");

        (bool allowedEval, bytes32 reasonEval) =
            plane.evaluateAction(proposalHash, MODEL_ID, SIGNER_KEY);
        assertFalse(allowedEval, "evaluateAction deve bloquear proposta vetada");
        assertEq(reasonEval, ReasonCodes.SAFETY_VETO, "evaluateAction deve retornar SAFETY_VETO");

        // 5. Irreversibilidade append-only: regravar veto para a mesma proposta deve reverter.
        vm.prank(caller);
        vm.expectRevert();
        plane.recordSignedSafetyVeto(
            proposalHash, reasonCode, sig, guardianPubkey, ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
    }

    /// @notice Valida o contrato `ISafetyPlane` v1.5 (`vetoHash`) no `SafetyPlane` de produção.
    function test_contract_safety_plane_exposes_veto_hash() public {
        _assertVetoHashContract(prodPlane, guardian, PROPOSAL_EXPLICIT, CUSTOM_REASON);
        _assertVetoHashContract(prodPlane, guardian, PROPOSAL_DEFAULT, bytes32(0));
    }

    /// @notice Valida o contrato `ISafetyPlane` v1.5 (`vetoHash`) no `SafetyPlaneStub` (Stage 0).
    function test_contract_safety_plane_stub_exposes_veto_hash() public {
        _assertVetoHashContract(stubPlane, address(this), PROPOSAL_EXPLICIT, CUSTOM_REASON);
        _assertVetoHashContract(stubPlane, address(this), PROPOSAL_DEFAULT, bytes32(0));
    }

    /// @notice Valida o contrato `ISafetyPlane` v1.5 (`vetoHash`) no `AegisSafetyPlane` (Stage 3).
    function test_contract_aegis_safety_plane_exposes_veto_hash() public {
        _assertVetoHashContract(aegisPlane, guardian, PROPOSAL_EXPLICIT, CUSTOM_REASON);
        _assertVetoHashContract(aegisPlane, guardian, PROPOSAL_DEFAULT, bytes32(0));
    }

    /// @notice Valida que `setProposalVeto(false)` não pode revogar um veto assinado em nenhum implementador.
    function test_contract_signed_veto_irreversible_across_implementers() public {
        bytes memory prodSig = _signVetoDigest(address(prodPlane), PROPOSAL_EXPLICIT, bytes32(0));
        vm.prank(guardian);
        prodPlane.recordSignedSafetyVeto(
            PROPOSAL_EXPLICIT,
            bytes32(0),
            prodSig,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        vm.prank(guardian);
        vm.expectRevert(
            abi.encodeWithSelector(SafetyPlane.SignedVetoIrreversible.selector, PROPOSAL_EXPLICIT)
        );
        prodPlane.setProposalVeto(PROPOSAL_EXPLICIT, false);

        bytes memory stubSig = _signVetoDigest(address(stubPlane), PROPOSAL_EXPLICIT, bytes32(0));
        stubPlane.recordSignedSafetyVeto(
            PROPOSAL_EXPLICIT,
            bytes32(0),
            stubSig,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        vm.expectRevert(
            abi.encodeWithSelector(
                SafetyPlaneStub.SignedVetoIrreversible.selector, PROPOSAL_EXPLICIT
            )
        );
        stubPlane.setProposalVeto(PROPOSAL_EXPLICIT, false);

        bytes memory aegisSig = _signVetoDigest(address(aegisPlane), PROPOSAL_EXPLICIT, bytes32(0));
        vm.prank(guardian);
        aegisPlane.recordSignedSafetyVeto(
            PROPOSAL_EXPLICIT,
            bytes32(0),
            aegisSig,
            guardianPubkey,
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        vm.prank(guardian);
        vm.expectRevert(
            abi.encodeWithSelector(
                AegisSafetyPlane.SignedVetoIrreversible.selector, PROPOSAL_EXPLICIT
            )
        );
        aegisPlane.setProposalVeto(PROPOSAL_EXPLICIT, false);
    }
}
