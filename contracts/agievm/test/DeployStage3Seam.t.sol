// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployStage3} from "../script/DeployStage3.s.sol";
import {ActionGate} from "../src/ActionGate.sol";
import {IEd25519Verifier} from "../src/IEd25519Verifier.sol";
import {ISeamS6} from "../src/ISeamS6.sol";
import {MockChatModel} from "../src/MockChatModel.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {SeamS6AxiomaticCore} from "../src/SeamS6AxiomaticCore.sol";
import {SeamS7Stub} from "./mocks/SafetyPlaneStub.sol";

/// @notice Verificador Ed25519 determinístico mínimo usado apenas nos testes de costura do `DeployStage3`.
contract StubEd25519VerifierForSeam is IEd25519Verifier {
    function verifyEd25519(bytes32, bytes calldata, bytes calldata) external pure override returns (bool) {
        return false;
    }

    function verifyMessage(bytes calldata, bytes calldata, bytes calldata) external pure override returns (bool) {
        return false;
    }

    function verify(bytes32, bytes calldata, bytes calldata, bytes32 signatureScheme)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (signatureScheme != ReasonCodes.SCHEME_ED25519) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }
        return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function supportedScheme() external pure override returns (bytes32) {
        return ReasonCodes.SCHEME_ED25519;
    }
}

/// @title DeployStage3SeamTest
/// @notice Teste de costura (seam) do script `script/DeployStage3.s.sol`.
contract DeployStage3SeamTest is Test {
    uint256 private constant ANVIL_DEFAULT_PK = 0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80;

    DeployStage3 private deployStage3;
    MockChatModel private explicitModel;
    StubEd25519VerifierForSeam private ed25519Verifier;

    function setUp() public {
        vm.warp(1_700_000_000);
        deployStage3 = new DeployStage3();
        explicitModel = new MockChatModel(
            "explicit-stage3-chat-model", bytes("resposta-explicita-stage3"), keccak256("salt-explicit-stage3")
        );
        ed25519Verifier = new StubEd25519VerifierForSeam();
    }

    /// @notice Valida que `DeployStage3.run()` implanta `SignatureVerifierRouter`, vincula `WormGraphReceiptAnchor`
    ///         e `HtnStepVerifier`, configura `defaultMaxGas` e registra o modelo explícito informado.
    function testDeployStage3WiresRouterAndReceiptAnchor() public {
        DeployStage3.Deployment memory d =
            deployStage3.run(address(explicitModel), address(ed25519Verifier), address(0), false);

        assertTrue(address(d.verifierRouter) != address(0), "SignatureVerifierRouter deve ser implantado");
        assertEq(
            address(d.gate.signatureVerifier()),
            address(d.verifierRouter),
            "ActionGate deve apontar para SignatureVerifierRouter"
        );
        assertEq(
            address(d.safetyPlane.signatureVerifier()),
            address(d.verifierRouter),
            "SafetyPlane deve apontar para SignatureVerifierRouter"
        );
        assertTrue(
            d.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_ECDSA_SECP256K1) != address(0),
            "Router deve registrar ECDSAVerifier"
        );
        assertTrue(
            d.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_EIP1271) != address(0),
            "Router deve registrar EIP1271Verifier"
        );
        assertTrue(
            d.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_P256_SECP256R1) != address(0),
            "Router deve registrar P256Verifier"
        );
        assertEq(
            d.verifierRouter.resolveVerifier(ReasonCodes.SCHEME_ED25519),
            address(ed25519Verifier),
            "Router deve registrar o verificador Ed25519 informado"
        );

        assertTrue(address(d.gate.receiptAnchor()) != address(0), "ActionGate.receiptAnchor() nao pode ser address(0)");
        assertEq(
            address(d.gate.receiptAnchor()),
            address(d.receiptAnchor),
            "ActionGate deve estar vinculado ao WormGraphReceiptAnchor implantado"
        );
        assertEq(
            d.receiptAnchor.actionGate(),
            address(d.gate),
            "WormGraphReceiptAnchor deve autorizar apenas o ActionGate implantado"
        );
        assertEq(
            address(d.gate.htnStepVerifier()),
            address(d.htnStepVerifier),
            "ActionGate deve estar vinculado ao HtnStepVerifier implantado"
        );
        assertEq(
            d.registry.resolve(deployStage3.DEFAULT_MODEL_ID()),
            address(explicitModel),
            "ModelRegistry deve resolver para o modelo explicito informado"
        );
        assertEq(
            d.safetyPlane.defaultMaxGas(), deployStage3.DEFAULT_MAX_GAS(), "SafetyPlane deve configurar defaultMaxGas"
        );
        assertEq(
            d.gate.defaultActionScope(),
            deployStage3.DEFAULT_POLICY_SCOPE(),
            "ActionGate deve configurar defaultActionScope alinhado a politica ativa"
        );

        // Executa uma acao V2 com CAP_HTN_STEP ponta a ponta no stack implantado por DeployStage3.
        address signer = vm.addr(ANVIL_DEFAULT_PK);
        SeamS6AxiomaticCore seamS6 = SeamS6AxiomaticCore(address(d.gate.seamS6()));
        assertTrue(address(seamS6) != address(0), "DeployStage3 deve configurar SeamS6");
        assertTrue(d.gate.seamS6Required(), "DeployStage3 deve exigir SeamS6");

        SeamS7Stub seamS7 = new SeamS7Stub();
        vm.startPrank(signer);
        d.gate.setSeamS7(seamS7);
        seamS6.recordQuorumDecision(
            keccak256("deploy-stage3-seam-proposal"),
            ISeamS6.Verdict.APPROVED,
            seamS6.CANONICAL_CONSTITUTIONAL_ROOT(),
            keccak256("deploy-stage3-seam-quorum"),
            ReasonCodes.APPROVED
        );
        vm.stopPrank();

        ActionGate.ActionRequestV2 memory req;
        req.proposalHash = keccak256("deploy-stage3-seam-proposal");
        req.modelId = deployStage3.DEFAULT_MODEL_ID();
        req.nonce = 1;
        req.prompt = bytes("verificar deploy stage3 completo");
        req.pubkey = abi.encodePacked(signer);
        req.signatureScheme = ReasonCodes.SCHEME_ECDSA_SECP256K1;
        req.capabilityFlags = d.gate.CAP_HTN_STEP();
        req.actionScope = deployStage3.DEFAULT_POLICY_SCOPE();
        req.planId = keccak256("plan-deploy-stage3-seam");
        req.stepIndex = 1;
        req.parentReceiptHash = bytes32(0);
        req.policyEpoch = d.safetyPlane.currentPolicyEpoch().epochId;

        bytes32 digest = d.gate.computeRequestV2MessageHash(req);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ANVIL_DEFAULT_PK, digest);
        req.signature = abi.encodePacked(r, s, v);

        ActionGate.GateResult memory res = d.gate.executeRequestV2(req);
        assertTrue(res.approved, "executeRequestV2 deve aprovar no stack DeployStage3");
        assertEq(res.reasonCode, ReasonCodes.APPROVED, "reasonCode deve ser APPROVED");
        assertEq(d.receiptAnchor.sequence(), 1, "recibo deve ser ancorado no WormGraphReceiptAnchor");
        assertEq(d.receiptAnchor.latestReceiptHash(), res.receiptHash, "ultimo recibo deve corresponder ao retorno");
    }

    /// @notice Valida que `DeployStage3.run()` falha fechado sem fallback silencioso para `MockChatModel`.
    function testDeployStage3RevertsWithoutExplicitModelOrEd25519() public {
        vm.expectRevert(DeployStage3.MissingChatModel.selector);
        deployStage3.run(address(0), address(ed25519Verifier), address(0), false);

        vm.expectRevert(DeployStage3.MissingEd25519Verifier.selector);
        deployStage3.run(address(explicitModel), address(0), address(0), false);
    }
}
