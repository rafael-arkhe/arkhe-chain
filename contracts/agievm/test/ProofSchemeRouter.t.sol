// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {stdJson} from "forge-std/StdJson.sol";
import {DeployProofSchemeAdapters} from "../script/DeployProofSchemeAdapters.s.sol";
import {IWinterfellAttestationBridgeVerifier} from "../src/IWinterfellStarkVerifier.sol";
import {PqStarkVerifierAdapter} from "../src/PqStarkVerifierAdapter.sol";
import {ProofSchemeRouter} from "../src/ProofSchemeRouter.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {WinterfellAttestationBridgeVerifier} from "../src/WinterfellAttestationBridgeVerifier.sol";
import {Bls12381GoldenVectors} from "./mocks/Bls12381GoldenVectors.sol";

/// @title ProofSchemeRouterTest
/// @notice Suíte Foundry ponta a ponta para `ProofSchemeRouter` + `PqStarkVerifierAdapter` +
///         `WinterfellAttestationBridgeVerifier` validando compromissos `bytes32` assinados
///         por quórum cross-chain (Juno/CosmWasm `proof-scheme-router` com `winter-verifier-0.13`)
///         e rejeitando forjas, quórum insuficiente, assinaturas maleáveis e atestações expiradas.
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

    ProofSchemeRouter private router;
    WinterfellAttestationBridgeVerifier private bridgeVerifier;
    PqStarkVerifierAdapter private pqAdapter;

    address private attestor1;
    address private attestor2;
    address private attestor3;

    string private vectorsJson;

    function setUp() public {
        vm.warp(1_800_000_000);
        vectorsJson = vm.readFile("../../circuits/schemes/test_vectors.json");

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

    /// @notice Verifica que `DeployProofSchemeAdapters.runWithAttestationBridge` substitui o estado
    ///         inativo (`externalVerifier == address(0)`), registra `PROOF_SCHEME_PQ_STARK_HASH`
    ///         no `ProofSchemeRouter` e aprova um compromisso atestado pelo quórum ponta a ponta.
    function test_deployScript_runWithAttestationBridge_wiresActivePqStarkScheme() public {
        ProofSchemeRouter deployRouter = new ProofSchemeRouter(DEFAULT_SENDER);
        DeployProofSchemeAdapters deployScript = new DeployProofSchemeAdapters();

        Bls12381GoldenVectors.GoldenVk memory v = Bls12381GoldenVectors.vk();
        uint256[4][] memory icRaw = Bls12381GoldenVectors.icArray();
        bytes[] memory icBytes = new bytes[](icRaw.length);
        for (uint256 i = 0; i < icRaw.length; i++) {
            icBytes[i] = abi.encodePacked(icRaw[i]);
        }

        DeployProofSchemeAdapters.Bls12381VkConfig memory blsCfg = DeployProofSchemeAdapters.Bls12381VkConfig({
            pinnedImageId: Bls12381GoldenVectors.BLS_IMAGE_ID,
            alpha1: abi.encodePacked(v.alpha1),
            beta2: abi.encodePacked(v.beta2),
            gamma2: abi.encodePacked(v.gamma2),
            delta2: abi.encodePacked(v.delta2),
            ic: icBytes
        });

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
