// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {DeployProofSchemeAdapters} from "../script/DeployProofSchemeAdapters.s.sol";
import {IProofSchemeVerifier} from "../src/IProofSchemeVerifier.sol";
import {IWinterfellAttestationBridgeVerifier, IWinterfellStarkVerifier} from "../src/IWinterfellStarkVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {WinterfellAttestationBridgeVerifier} from "../src/WinterfellAttestationBridgeVerifier.sol";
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
/// @notice Suíte consumidora Foundry ponta a ponta para `ProofSchemeRouter` + `PqStarkVerifierAdapter`,
///         validando tanto o contrato ABI canônico de `IWinterfellStarkVerifier` (Stylus + vetor dourado
///         real `VEC-PQSTARK-001`) quanto o verificador `WinterfellAttestationBridgeVerifier` (quórum
///         EIP-712 cross-chain com TTL fail-closed).
contract ProofSchemeRouterTest is Test {
    using stdJson for string;

    uint256 private constant ATTESTOR_1_PK = 0xA77E5701;
    uint256 private constant ATTESTOR_2_PK = 0xA77E5702;
    uint256 private constant ATTESTOR_3_PK = 0xA77E5703;
    uint256 private constant ROGUE_PK = 0xBAD00001;

    uint256 private constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    bytes32 private constant PQ_IMAGE_ID = 0x1111111111111111111111111111111111111111111111111111111111111111;
    bytes32 private constant JUNO_SOURCE_CHAIN_ID = keccak256("juno-cosmwasm-proof-scheme-router-v1");
    uint32 private constant SECURITY_BITS = 127;
    uint64 private constant MAX_TTL_SECS = 600;

    string private vectorsJson;

    ProofSchemeRouter private router;
    WinterfellAttestationBridgeVerifier private bridgeVerifier;
    PqStarkVerifierAdapter private pqAdapter;

    ProofSchemeRouter private stylusRouter;
    MockWinterfellStarkVerifier private mockWinterfell;
    PqStarkVerifierAdapter private stylusPqAdapter;

    address private attestor1;
    address private attestor2;
    address private attestor3;

    function setUp() public {
        vm.warp(1_800_000_000);
        vectorsJson = vm.readFile("../../circuits/schemes/test_vectors.json");

        mockWinterfell = new MockWinterfellStarkVerifier(PQ_IMAGE_ID, SECURITY_BITS);
        (bytes memory canonicalEnvelope, bytes32[] memory canonicalInputs) = _loadRealWinterfellVector();
        mockWinterfell.registerCanonicalProof(canonicalEnvelope, canonicalInputs);

        stylusPqAdapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(mockWinterfell));
        stylusRouter = new ProofSchemeRouter(address(this));
        stylusRouter.registerSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, address(stylusPqAdapter));
        stylusRouter.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        attestor1 = vm.addr(ATTESTOR_1_PK);
        attestor2 = vm.addr(ATTESTOR_2_PK);
        attestor3 = vm.addr(ATTESTOR_3_PK);

        address[] memory attestors = new address[](3);
        attestors[0] = attestor1;
        attestors[1] = attestor2;
        attestors[2] = attestor3;

        bridgeVerifier = new WinterfellAttestationBridgeVerifier(
            address(this), PQ_IMAGE_ID, SECURITY_BITS, JUNO_SOURCE_CHAIN_ID, MAX_TTL_SECS, attestors, 2
        );
        pqAdapter = new PqStarkVerifierAdapter(address(this), PQ_IMAGE_ID, 96, address(bridgeVerifier));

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

    function _loadCanonicalWinterfellVector()
        internal
        view
        returns (bytes32 imageId, bytes16 finalState, bytes32 sourceProofHash, bytes32[] memory publicInputs)
    {
        bytes memory rawEnvelope =
            vm.parseBytes(string.concat("0x", vectorsJson.readString(".vectors[2].proof_bytes_hex")));
        assertGe(rawEnvelope.length, 48, "vetor Winterfell canonico deve conter cabecalho de 48 bytes");

        assembly ("memory-safe") {
            imageId := mload(add(rawEnvelope, 32))
            finalState := mload(add(rawEnvelope, 64))
        }
        sourceProofHash = keccak256(rawEnvelope);

        publicInputs = new bytes32[](2);
        publicInputs[0] =
            vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[0]")));
        publicInputs[1] =
            vm.parseBytes32(string.concat("0x", vectorsJson.readString(".vectors[2].public_inputs_hex[1]")));
    }

    function _signDigest(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _buildBridgeEnvelope(
        bytes32 imageId,
        bytes16 finalState,
        bytes32 commitment,
        bytes32 sourceProofHash,
        bytes32 sourceChain,
        uint64 attestedAt,
        uint64 expiresAt,
        bytes[] memory signatures
    ) internal pure returns (bytes memory) {
        IWinterfellAttestationBridgeVerifier.WinterfellBridgeAttestation memory att =
            IWinterfellAttestationBridgeVerifier.WinterfellBridgeAttestation({
                commitment: commitment,
                sourceProofHash: sourceProofHash,
                attestedAt: attestedAt,
                expiresAt: expiresAt,
                sourceChainId: sourceChain,
                signatures: signatures
            });
        return abi.encodePacked(imageId, finalState, abi.encode(att));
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
            stylusRouter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertTrue(okRouter, "vetor real Winterfell VEC-PQSTARK-001 deve ser aprovado no ProofSchemeRouter");
        assertEq(reasonRouter, ReasonCodes.APPROVED);

        (bool okAdapter, bytes32 reasonAdapter) =
            stylusPqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, inputs);
        assertTrue(okAdapter, "vetor real Winterfell VEC-PQSTARK-001 deve ser aprovado no PqStarkVerifierAdapter");
        assertEq(reasonAdapter, ReasonCodes.APPROVED);

        // 2. Mutação de 1 bit no corpo da prova Winterfell deve falhar fechado.
        bytes memory tamperedProof = abi.encodePacked(envelope);
        tamperedProof[tamperedProof.length - 1] ^= 0x01;
        (bool okTampered, bytes32 reasonTampered) =
            stylusRouter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, tamperedProof, inputs);
        assertFalse(okTampered, "mutacao de 1 bit na prova Winterfell deve falhar fechado");
        assertEq(reasonTampered, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Mutação de 1 bit em publicInputs[0] deve falhar fechado.
        bytes32[] memory tamperedInputs = new bytes32[](2);
        tamperedInputs[0] = bytes32(uint256(inputs[0]) ^ 1);
        tamperedInputs[1] = inputs[1];
        (bool okTamperedInputs, bytes32 reasonTamperedInputs) =
            stylusRouter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, envelope, tamperedInputs);
        assertFalse(okTamperedInputs, "mutacao em publicInputs deve falhar fechado");
        assertEq(reasonTamperedInputs, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. `imageId` divergente no cabeçalho do envelope deve falhar fechado.
        bytes memory wrongImageEnvelope = abi.encodePacked(envelope);
        wrongImageEnvelope[0] ^= 0xFF;
        (bool okWrongImage, bytes32 reasonWrongImage) =
            stylusPqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, wrongImageEnvelope, inputs);
        assertFalse(okWrongImage, "imageId divergente deve falhar fechado");
        assertEq(reasonWrongImage, ReasonCodes.REJECTED_INVALID_PROOF);

        // 5. Esquema não suportado (ex.: BN254 enviado ao PqStarkVerifierAdapter) deve falhar fechado.
        (bool okWrongScheme, bytes32 reasonWrongScheme) =
            stylusPqAdapter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_BN254_GROTH16, envelope, inputs);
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

    /// @notice Consumidor canônico Foundry: valida aceitação ponta a ponta via
    ///         `ProofSchemeRouter` -> `PqStarkVerifierAdapter` -> `WinterfellAttestationBridgeVerifier`
    ///         para compromisso `bytes32` assinado por quórum 2-de-3 e rejeição fail-closed de
    ///         compromissos forjados, entradas mutadas, quórum inválido, assinaturas maleáveis e TTL expirado.
    function test_pqStarkAdapter_acceptsQuorumAttestedCommitmentAndRejectsForgedOrExpired() public {
        assertTrue(bridgeVerifier.FN_DSA_DEFERRED(), "FN-DSA deve permanecer explicitamente adiado");

        (bytes32 imageId, bytes16 finalState, bytes32 sourceProofHash, bytes32[] memory publicInputs) =
            _loadCanonicalWinterfellVector();
        assertEq(imageId, PQ_IMAGE_ID);

        uint64 nowTs = uint64(vm.getBlockTimestamp());
        uint64 expiresAt = nowTs + 300;

        bytes32 commitment = bridgeVerifier.computeProofCommitment(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, finalState, publicInputs, sourceProofHash
        );
        bytes32 digest = bridgeVerifier.computeAttestationDigest(commitment, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt);

        bytes[] memory validSigs = new bytes[](2);
        validSigs[0] = _signDigest(ATTESTOR_1_PK, digest);
        validSigs[1] = _signDigest(ATTESTOR_2_PK, digest);

        bytes memory validEnvelope = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt, validSigs
        );

        // 1. Caminho feliz ponta a ponta via ProofSchemeRouter -> PqStarkVerifierAdapter -> BridgeVerifier.
        uint256 gasBefore = gasleft();
        (bool okValid, bytes32 reasonValid) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, publicInputs);
        uint256 gasUsed = gasBefore - gasleft();
        assertTrue(okValid, "compromisso atestado por quorum 2-de-3 deve ser aprovado");
        assertEq(reasonValid, ReasonCodes.APPROVED);
        assertLt(gasUsed, 150_000, "verificacao via ponte de atestacao deve manter baixo custo de gas");

        // 2. Compromisso forjado (mesmo assinado pelo quórum) deve falhar fechado.
        bytes32 forgedCommitment = bytes32(uint256(commitment) ^ 1);
        bytes32 forgedDigest =
            bridgeVerifier.computeAttestationDigest(forgedCommitment, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt);
        bytes[] memory forgedCommitSigs = new bytes[](2);
        forgedCommitSigs[0] = _signDigest(ATTESTOR_1_PK, forgedDigest);
        forgedCommitSigs[1] = _signDigest(ATTESTOR_2_PK, forgedDigest);
        bytes memory forgedCommitEnv = _buildBridgeEnvelope(
            imageId,
            finalState,
            forgedCommitment,
            sourceProofHash,
            JUNO_SOURCE_CHAIN_ID,
            nowTs,
            expiresAt,
            forgedCommitSigs
        );
        (bool okForgedCommit, bytes32 rForgedCommit) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, forgedCommitEnv, publicInputs);
        assertFalse(okForgedCommit, "compromisso divergente deve falhar fechado");
        assertEq(rForgedCommit, ReasonCodes.REJECTED_INVALID_PROOF);

        // 3. Mutação de 1 bit em publicInputs deve falhar fechado.
        bytes32[] memory badInputs = new bytes32[](2);
        badInputs[0] = bytes32(uint256(publicInputs[0]) ^ 1);
        badInputs[1] = publicInputs[1];
        (bool okBadInputs, bytes32 rBadInputs) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, badInputs);
        assertFalse(okBadInputs, "publicInputs mutados devem falhar fechado");
        assertEq(rBadInputs, ReasonCodes.REJECTED_INVALID_PROOF);

        // 4. Quórum insuficiente (apenas 1 assinatura) deve falhar fechado.
        bytes[] memory singleSig = new bytes[](1);
        singleSig[0] = _signDigest(ATTESTOR_1_PK, digest);
        bytes memory underQuorumEnv = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt, singleSig
        );
        (bool okUnderQuorum, bytes32 rUnderQuorum) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, underQuorumEnv, publicInputs);
        assertFalse(okUnderQuorum, "quorum insuficiente (1-de-3) deve falhar fechado");
        assertEq(rUnderQuorum, ReasonCodes.REJECTED_INVALID_PROOF);

        // 5. Assinatura duplicada do mesmo atestador não pode satisfazer quórum 2-de-3.
        bytes[] memory dupSigs = new bytes[](2);
        dupSigs[0] = _signDigest(ATTESTOR_1_PK, digest);
        dupSigs[1] = _signDigest(ATTESTOR_1_PK, digest);
        bytes memory dupEnv = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt, dupSigs
        );
        (bool okDup, bytes32 rDup) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, dupEnv, publicInputs);
        assertFalse(okDup, "assinatura duplicada do mesmo atestador deve falhar fechado");
        assertEq(rDup, ReasonCodes.REJECTED_INVALID_PROOF);

        // 6. Assinante não autorizado no quórum deve falhar fechado.
        bytes[] memory rogueSigs = new bytes[](2);
        rogueSigs[0] = _signDigest(ATTESTOR_1_PK, digest);
        rogueSigs[1] = _signDigest(ROGUE_PK, digest);
        bytes memory rogueEnv = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt, rogueSigs
        );
        (bool okRogue, bytes32 rRogue) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, rogueEnv, publicInputs);
        assertFalse(okRogue, "assinante nao autorizado deve falhar fechado");
        assertEq(rRogue, ReasonCodes.REJECTED_INVALID_PROOF);

        // 7. Assinatura maleável high-s deve falhar fechado.
        (uint8 v2, bytes32 r2, bytes32 s2) = vm.sign(ATTESTOR_2_PK, digest);
        bytes32 highS = bytes32(SECP256K1_N - uint256(s2));
        uint8 flippedV = v2 == 27 ? 28 : 27;
        bytes[] memory highSSigs = new bytes[](2);
        highSSigs[0] = _signDigest(ATTESTOR_1_PK, digest);
        highSSigs[1] = abi.encodePacked(r2, highS, flippedV);
        bytes memory highSEnv = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt, highSSigs
        );
        (bool okHighS, bytes32 rHighS) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, highSEnv, publicInputs);
        assertFalse(okHighS, "assinatura maleavel high-s deve falhar fechado");
        assertEq(rHighS, ReasonCodes.REJECTED_INVALID_PROOF);

        // 8. Cadeia de origem divergente deve falhar fechado.
        bytes32 wrongChain = keccak256("wrong-chain-id");
        bytes32 wrongChainDigest = bridgeVerifier.computeAttestationDigest(commitment, wrongChain, nowTs, expiresAt);
        bytes[] memory wrongChainSigs = new bytes[](2);
        wrongChainSigs[0] = _signDigest(ATTESTOR_1_PK, wrongChainDigest);
        wrongChainSigs[1] = _signDigest(ATTESTOR_2_PK, wrongChainDigest);
        bytes memory wrongChainEnv = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, wrongChain, nowTs, expiresAt, wrongChainSigs
        );
        (bool okWrongChain, bytes32 rWrongChain) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, wrongChainEnv, publicInputs);
        assertFalse(okWrongChain, "sourceChainId divergente deve falhar fechado");
        assertEq(rWrongChain, ReasonCodes.REJECTED_INVALID_PROOF);

        // 9. Janela TTL acima do teto maxAttestationTtlSecs deve falhar fechado.
        uint64 excessiveExpiresAt = nowTs + MAX_TTL_SECS + 1;
        bytes32 excessiveDigest =
            bridgeVerifier.computeAttestationDigest(commitment, JUNO_SOURCE_CHAIN_ID, nowTs, excessiveExpiresAt);
        bytes[] memory excessiveSigs = new bytes[](2);
        excessiveSigs[0] = _signDigest(ATTESTOR_1_PK, excessiveDigest);
        excessiveSigs[1] = _signDigest(ATTESTOR_2_PK, excessiveDigest);
        bytes memory excessiveEnv = _buildBridgeEnvelope(
            imageId,
            finalState,
            commitment,
            sourceProofHash,
            JUNO_SOURCE_CHAIN_ID,
            nowTs,
            excessiveExpiresAt,
            excessiveSigs
        );
        (bool okExcessive, bytes32 rExcessive) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, excessiveEnv, publicInputs);
        assertFalse(okExcessive, "TTL acima do teto maxAttestationTtlSecs deve falhar fechado");
        assertEq(rExcessive, ReasonCodes.REJECTED_INVALID_PROOF);

        // 10. Atestação com timestamp futuro (attestedAt > block.timestamp) deve falhar fechado.
        uint64 futureAt = nowTs + 10;
        uint64 futureExp = futureAt + 300;
        bytes32 futureDigest =
            bridgeVerifier.computeAttestationDigest(commitment, JUNO_SOURCE_CHAIN_ID, futureAt, futureExp);
        bytes[] memory futureSigs = new bytes[](2);
        futureSigs[0] = _signDigest(ATTESTOR_1_PK, futureDigest);
        futureSigs[1] = _signDigest(ATTESTOR_2_PK, futureDigest);
        bytes memory futureEnv = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, futureAt, futureExp, futureSigs
        );
        (bool okFuture, bytes32 rFuture) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, futureEnv, publicInputs);
        assertFalse(okFuture, "atestacao futura deve falhar fechado");
        assertEq(rFuture, ReasonCodes.REJECTED_INVALID_PROOF);

        // 11. Atestação expirada (block.timestamp >= expiresAt) deve falhar fechado.
        vm.warp(expiresAt);
        (bool okExpired, bytes32 rExpired) =
            router.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, validEnvelope, publicInputs);
        assertFalse(okExpired, "atestacao com TTL expirado deve falhar fechado");
        assertEq(rExpired, ReasonCodes.REJECTED_INVALID_PROOF);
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

    /// @notice Verifica que `DeployProofSchemeAdapters.runWithAttestationBridge` substitui o estado
    ///         inativo (`externalVerifier == address(0)`), registra `PROOF_SCHEME_PQ_STARK_HASH`
    ///         no `ProofSchemeRouter` e aprova um compromisso atestado pelo quórum ponta a ponta.
    function test_deployScript_runWithAttestationBridge_wiresActivePqStarkScheme() public {
        ProofSchemeRouter deployRouter = new ProofSchemeRouter(DEFAULT_SENDER);
        DeployProofSchemeAdapters deployScript = new DeployProofSchemeAdapters();
        DeployProofSchemeAdapters.Bls12381VkConfig memory blsCfg = _buildBlsDeployConfig();

        address[] memory attestors = new address[](3);
        attestors[0] = attestor1;
        attestors[1] = attestor2;
        attestors[2] = attestor3;

        DeployProofSchemeAdapters.WinterfellBridgeConfig memory pqBridgeCfg =
            DeployProofSchemeAdapters.WinterfellBridgeConfig({
                governance: address(this),
                pinnedImageId: PQ_IMAGE_ID,
                minSecurityBits: SECURITY_BITS,
                sourceChainId: JUNO_SOURCE_CHAIN_ID,
                maxAttestationTtlSecs: MAX_TTL_SECS,
                attestors: attestors,
                quorumThreshold: 2
            });

        (, WinterfellAttestationBridgeVerifier deployedBridge, PqStarkVerifierAdapter deployedPq) =
            deployScript.runWithAttestationBridge(deployRouter, blsCfg, pqBridgeCfg);

        assertEq(
            deployRouter.resolveSchemeVerifier(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH),
            address(deployedPq),
            "PROOF_SCHEME_PQ_STARK_HASH deve estar registrado no roteador"
        );
        assertEq(
            deployedPq.externalVerifier(),
            address(deployedBridge),
            "externalVerifier deve apontar para WinterfellAttestationBridgeVerifier"
        );

        vm.prank(DEFAULT_SENDER);
        deployRouter.setSchemePolicy(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, ProofSchemeRouter.ProofSchemeStatus.ACTIVE, 0, true
        );

        (bytes32 imageId, bytes16 finalState, bytes32 sourceProofHash, bytes32[] memory publicInputs) =
            _loadCanonicalWinterfellVector();
        uint64 nowTs = uint64(vm.getBlockTimestamp());
        uint64 expiresAt = nowTs + 300;
        bytes32 commitment = deployedBridge.computeProofCommitment(
            ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, finalState, publicInputs, sourceProofHash
        );
        bytes32 digest = deployedBridge.computeAttestationDigest(commitment, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt);
        bytes[] memory sigs = new bytes[](2);
        sigs[0] = _signDigest(ATTESTOR_2_PK, digest);
        sigs[1] = _signDigest(ATTESTOR_3_PK, digest);

        bytes memory env = _buildBridgeEnvelope(
            imageId, finalState, commitment, sourceProofHash, JUNO_SOURCE_CHAIN_ID, nowTs, expiresAt, sigs
        );
        (bool ok, bytes32 reason) =
            deployRouter.verifyProofEnvelope(ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH, env, publicInputs);
        assertTrue(ok, "esquema PQ-STARK implantado via bridge deve aprovar compromisso valido");
        assertEq(reason, ReasonCodes.APPROVED);
    }
}
