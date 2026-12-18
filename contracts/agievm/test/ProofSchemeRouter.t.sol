// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {DeployProofSchemeAdapters} from "../script/DeployProofSchemeAdapters.s.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {IWinterfellStarkVerifier} from "../src/IWinterfellStarkVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";
import {MockWinterfellStarkVerifier} from "./mocks/MockWinterfellStarkVerifier.sol";

/// @notice Stub compatível com `IWinterfellStarkVerifier` sem `IS_TEST_ONLY_MOCK` para validar
///         o fluxo de registro em redes não-locais no script `DeployProofSchemeAdapters`.
contract ProductionStylusWinterfellStub is IWinterfellStarkVerifier {
    bytes32 public immutable override pinnedImageId;
    uint32 public immutable override minSecurityBits;

    constructor(bytes32 pinnedImageId_, uint32 minSecurityBits_) {
        pinnedImageId = pinnedImageId_;
        minSecurityBits = minSecurityBits_;
    }

    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata, bytes32[] calldata)
        external
        pure
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        return (false, ReasonCodes.REJECTED_INVALID_PROOF);
    }
}

/// @title ProofSchemeRouterTest
/// @notice Suíte consumidora Foundry que fixa o contrato ABI entre `IWinterfellStarkVerifier`,
///         `PqStarkVerifierAdapter`, `ProofSchemeRouter` e o vetor dourado real `VEC-PQSTARK-001`
///         de `circuits/schemes/test_vectors.json`.
contract ProofSchemeRouterTest is Test {
    using stdJson for string;

    bytes32 private constant PQ_IMAGE_ID = 0x1111111111111111111111111111111111111111111111111111111111111111;

    string private vectorsJson;
    ProofSchemeRouter private router;
    MockWinterfellStarkVerifier private mockWinterfell;
    PqStarkVerifierAdapter private pqAdapter;

    function setUp() public {
        vectorsJson = vm.readFile("../../circuits/schemes/test_vectors.json");

        mockWinterfell = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, 127);
        (bytes memory canonicalEnvelope, bytes32[] memory canonicalInputs) = _loadRealWinterfellVector();
        mockWinterfell.registerCanonicalProof(canonicalEnvelope, canonicalInputs);

        pqAdapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(mockWinterfell));

        router = new ProofSchemeRouter(address(this));
        router.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(pqAdapter));
        router.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );
    }

    function _loadRealWinterfellVector() internal view returns (bytes memory envelope, bytes32[] memory inputs) {
        string memory vectorId = vectorsJson.readString(".vectors[2].id");
        assertEq(vectorId, "VEC-PQSTARK-001", "indice 2 deve corresponder ao vetor VEC-PQSTARK-001");

        bytes32 imageId = vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].image_id_hex")));
        assertEq(imageId, PQ_IMAGE_ID, "image_id do vetor dourado deve coincidir com PQ_IMAGE_ID");

        envelope = vm.parseBytes(string.concat("0x", vectorsJson.readString(".vectors[2].proof_bytes_hex")));
        inputs = new bytes32[](2);
        inputs[0] = vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[0]")));
        inputs[1] = vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[1]")));
    }

    /// @notice Fixa os seletores ABI exatos compartilhados entre Solidity e o contrato Stylus.
    function test_winterfellAbiSelectors_matchCanonicalStylusContract() public pure {
        assertEq(
            IProofSchemeVerifier.verifyProofEnvelope.selector,
            bytes4(keccak256("verifyProofEnvelope(bytes32,bytes,bytes32[])")),
            "seletor verifyProofEnvelope divergente"
        );
        assertEq(
            IWinterfellStarkVerifier.minSecurityBits.selector,
            bytes4(keccak256("minSecurityBits()")),
            "seletor minSecurityBits divergente"
        );
        assertEq(
            IWinterfellStarkVerifier.pinnedImageId.selector,
            bytes4(keccak256("pinnedImageId()")),
            "seletor pinnedImageId divergente"
        );
    }

    /// @notice Consumidor obrigatório: verifica o vetor real `VEC-PQSTARK-001` via `ProofSchemeRouter`
    ///         e `PqStarkVerifierAdapter`, rejeitando provas adulteradas, entradas públicas mutadas,
    ///         `imageId` divergente e esquemas não suportados.
    function test_pqStarkAdapter_verifiesRealWinterfellVectorAndRejectsTamperedProof() public view {
        (bytes memory envelope, bytes32[] memory inputs) = _loadRealWinterfellVector();

        // 1. Vetor dourado real VEC-PQSTARK-001 deve passar ponta a ponta pelo roteador e adaptador.
        (bool okRouter, bytes32 reasonRouter) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertTrue(okRouter, "vetor real Winterfell VEC-PQSTARK-001 deve ser aprovado no ProofSchemeRouter");
        assertEq(reasonRouter, ReasonCodes.APPROVED);

        (bool okAdapter, bytes32 reasonAdapter) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertTrue(okAdapter, "vetor real Winterfell VEC-PQSTARK-001 deve ser aprovado no PqStarkVerifierAdapter");
        assertEq(reasonAdapter, ReasonCodes.APPROVED);

        // 2. Mutação de 1 bit no corpo da prova Winterfell deve falhar fechado.
        bytes memory tamperedProof = abi.encodePacked(envelope);
        tamperedProof[tamperedProof.length - 1] ^= 0x01;
        (bool okTampered, bytes32 reasonTampered) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, tamperedProof, inputs);
        assertFalse(okTampered, "mutacao de 1 bit na prova Winterfell deve falhar fechado");
        assertEq(reasonTampered, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Mutação de 1 bit em publicInputs[0] deve falhar fechado.
        bytes32[] memory tamperedInputs = new bytes32[](2);
        tamperedInputs[0] = bytes32(uint256(inputs[0]) ^ 1);
        tamperedInputs[1] = inputs[1];
        (bool okTamperedInputs, bytes32 reasonTamperedInputs) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, tamperedInputs);
        assertFalse(okTamperedInputs, "mutacao em publicInputs deve falhar fechado");
        assertEq(reasonTamperedInputs, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. `imageId` divergente no cabeçalho do envelope deve falhar fechado.
        bytes memory wrongImageEnvelope = abi.encodePacked(envelope);
        wrongImageEnvelope[0] ^= 0xFF;
        (bool okWrongImage, bytes32 reasonWrongImage) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, wrongImageEnvelope, inputs);
        assertFalse(okWrongImage, "imageId divergente deve falhar fechado");
        assertEq(reasonWrongImage, ReasonCodes.REJECTED_INVALID_PROOF);

        // 5. Esquema não suportado (ex.: BN254 enviado ao PqStarkVerifierAdapter) deve falhar fechado.
        (bool okWrongScheme, bytes32 reasonWrongScheme) =
            pqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, envelope, inputs);
        assertFalse(okWrongScheme, "esquema diferente de PROOF_SCHEME_PQ_STARK_HASH deve falhar fechado");
        assertEq(reasonWrongScheme, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    /// @notice Garante comportamento fail-closed para `minSecurityBits < 96`, `imageId` divergente
    ///         e adaptador sem verificador externo configurado.
    function test_pqStarkAdapter_failsClosedOnWeakSecurityOrImageIdMismatch() public {
        (bytes memory envelope, bytes32[] memory inputs) = _loadRealWinterfellVector();

        // Verificador com minSecurityBits < 96 deve ser rejeitado no construtor/governança.
        MockWinterfellStarkVerifier weakVerifier = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, 95);
        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(weakVerifier));

        // Verificador com pinnedImageId divergente deve ser rejeitado.
        MockWinterfellStarkVerifier wrongImageVerifier =
            new MockWinterfellStarkVerifier(keccak256("other-air-image"), 127);
        vm.expectRevert(PqStarkVerifierAdapter.InvalidStarkParameters.selector);
        new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(wrongImageVerifier));

        // Adaptador sem verificador externo falha fechado com REJECTED_UNSUPPORTED_PROOF_SCHEME.
        PqStarkVerifierAdapter unconfigured = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(0));
        (bool okUnconf, bytes32 reasonUnconf) =
            unconfigured.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertFalse(okUnconf);
        assertEq(reasonUnconf, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
    }

    function _buildBlsDeployConfig() internal pure returns (DeployProofSchemeAdapters.Bls12381VkConfig memory) {
        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        uint256[4][] memory icRaw = Bls12381GoldenVectors.icArray();
        bytes[] memory icBytes = new bytes[](icRaw.length);
        for (uint256 i = 0; i < icRaw.length; i++) {
            icBytes[i] = abi.encodePacked(icRaw[i]);
        }
        return DeployProofSchemeAdapters.Bls12381VkConfig({
            pinnedImageId: Bls12381GoldenVectors.BLS_IMAGE_ID,
            alpha1: abi.encodePacked(v.alpha1),
            beta2: abi.encodePacked(v.beta2),
            gamma2: abi.encodePacked(v.gamma2),
            delta2: abi.encodePacked(v.delta2),
            ic: icBytes
        });
    }

    /// @notice Em redes não-locais (ex.: Arbitrum Sepolia 421614), `DeployProofSchemeAdapters`
    ///         rejeita `externalVerifier == address(0)` e `MockWinterfellStarkVerifier`
    ///         (`IS_TEST_ONLY_MOCK == true`), aceitando apenas um verificador de produção Stylus.
    function test_deployProofSchemeAdapters_rejectsMockAndZeroVerifierOnNonLocalNetwork() public {
        uint256 arbitrumSepolia = 421614;
        vm.chainId(arbitrumSepolia);

        ProofSchemeRouter deployRouter = new ProofSchemeRouter(DEFAULT_SENDER);
        DeployProofSchemeAdapters deployScript = new DeployProofSchemeAdapters();
        DeployProofSchemeAdapters.Bls12381VkConfig memory blsCfg = _buildBlsDeployConfig();

        // 1. externalVerifier == address(0) deve reverter em rede não-local.
        DeployProofSchemeAdapters.PqStarkConfig memory zeroCfg = DeployProofSchemeAdapters.PqStarkConfig({
            governance: address(this), pinnedImageId: PQ_IMAGE_ID, minSecurityBits: 96, externalVerifier: address(0)
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployProofSchemeAdapters.MissingExternalWinterfellVerifier.selector, arbitrumSepolia
            )
        );
        deployScript.run(deployRouter, blsCfg, zeroCfg);

        // 2. MockWinterfellStarkVerifier (IS_TEST_ONLY_MOCK == true) deve reverter em rede não-local.
        DeployProofSchemeAdapters.PqStarkConfig memory mockCfg = DeployProofSchemeAdapters.PqStarkConfig({
            governance: address(this),
            pinnedImageId: PQ_IMAGE_ID,
            minSecurityBits: 96,
            externalVerifier: address(mockWinterfell)
        });
        vm.expectRevert(
            abi.encodeWithSelector(
                DeployProofSchemeAdapters.MockVerifierForbiddenOnNonLocalNetwork.selector,
                address(mockWinterfell),
                arbitrumSepolia
            )
        );
        deployScript.run(deployRouter, blsCfg, mockCfg);

        // 3. Verificador compatível com IWinterfellStarkVerifier de produção (sem IS_TEST_ONLY_MOCK)
        //    é aceito e registra PROOF_SCHEME_PQ_STARK_HASH no ProofSchemeRouter.
        ProductionStylusWinterfellStub prodVerifier = new ProductionStylusWinterfellStub(PQ_IMAGE_ID, 127);
        DeployProofSchemeAdapters.PqStarkConfig memory prodCfg = DeployProofSchemeAdapters.PqStarkConfig({
            governance: address(this),
            pinnedImageId: PQ_IMAGE_ID,
            minSecurityBits: 96,
            externalVerifier: address(prodVerifier)
        });
        (, PqStarkVerifierAdapter deployedPqAdapter) = deployScript.run(deployRouter, blsCfg, prodCfg);
        assertEq(
            deployRouter.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH),
            address(deployedPqAdapter),
            "DeployProofSchemeAdapters deve registrar PqStarkVerifierAdapter em rede nao-local"
        );
        assertEq(
            deployedPqAdapter.externalVerifier(),
            address(prodVerifier),
            "PqStarkVerifierAdapter deve apontar para o verificador Stylus de producao"
        );
    }
}
