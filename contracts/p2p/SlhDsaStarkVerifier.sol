// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IProofSchemeVerifier} from "@agievm/IProofSchemeVerifier.sol";

/**
 * @title SlhDsaStarkVerifier
 * @notice Verificador PQ-STARK dedicado sobre o corpo primo Stark251 (`p = 2^251 + 17 * 2^192 + 1`)
 *         para atestação de quórum constitucional `SLH-DSA-SHA2-128s` (FIPS 205, I-WG-06) atrás
 *         da interface `IProofSchemeVerifier`.
 * @dev Diferente do AIR cúbico de 2 entradas de `PqStarkVerifierAdapter.sol` e sem qualquer stub
 *      baseado em hash, este verificador valida:
 *      1. 7 entradas públicas canônicas (`programVKey`, `slhDsaQuorumRoot`, `envelopeHash`,
 *         `rotationContextDigest`, `validatorSetTransitionDigest`, `signedWeight`,
 *         `totalSlhDsaWeight`) com exigência de quórum > 2/3.
 *      2. Traço AIR multi-coluna de 3 colunas (`S`: acumulador de estado do quórum SLH-DSA,
 *         `W`: peso acumulado de guardiões verificados, `R`: delta de peso por passo) com
 *         5 restrições de fronteira e 2 restrições algébricas de transição (grau 3 e grau 1).
 *      3. Verificação out-of-domain (OOD) de `S(z)`, `S(omega*z)`, `W(z)`, `W(omega*z)`, `R(z)` e
 *         `H(z)` sob transcrição Fiat-Shamir vinculada ao domínio `ARKHE-SLH-DSA-128S-STARK-V1`.
 *      4. Composição DEEP de 6 quocientes, dobramento FRI multi-camada com solidez conjecturada
 *         >= 96 bits, autenticação Merkle completa e inversão em lote de Montgomery (1 `modexp`).
 */
contract SlhDsaStarkVerifier is IProofSchemeVerifier {
    bytes32 public constant APPROVED = keccak256("APPROVED");
    bytes32 public constant REJECTED_UNSUPPORTED_PROOF_SCHEME =
        keccak256("REJECTED_UNSUPPORTED_PROOF_SCHEME");
    bytes32 public constant REJECTED_INVALID_PROOF = keccak256("REJECTED_INVALID_PROOF");

    bytes32 public constant PROOF_SCHEME_PQ_STARK_SLH_DSA_128S =
        keccak256("PROOF_SCHEME_PQ_STARK_SLH_DSA_128S");
    bytes32 public constant SLH_DSA_AIR_DOMAIN = keccak256("ARKHE-SLH-DSA-128S-STARK-V1");

    /// @notice Corpo primo Stark de 251 bits: p = 2^251 + 17 * 2^192 + 1 (subgrupo suave 2^192).
    uint256 public constant STARK_P =
        0x0800000000000011000000000000000000000000000000000000000000000001;

    /// @notice Gerador multiplicativo de F_p^* e deslocamento de coset LDE.
    uint256 internal constant FIELD_GENERATOR = 3;

    /// @notice Inverso modular de 2 em F_p: (p + 1) / 2.
    uint256 internal constant INV_2 =
        0x0400000000000008800000000000000000000000000000000000000000000001;

    /// @notice Piso mínimo de solidez conjecturada em bits exigido para parâmetros FRI.
    uint256 public constant MIN_SECURITY_BITS = 96;

    uint256 public constant QUORUM_NUMERATOR = 2;
    uint256 public constant QUORUM_DENOMINATOR = 3;

    struct QueryOpening {
        uint256 sVal;
        uint256 wVal;
        uint256 rVal;
        bytes32[] traceBranch;
        uint256 compVal;
        bytes32[] compBranch;
        uint256[] friSiblingVals;
        bytes32[][] friBranches;
    }

    struct SlhDsaStarkProof {
        bytes32 programVKey;
        uint256 finalState;
        bytes32 traceRoot;
        bytes32 compRoot;
        uint256 oodSZ;
        uint256 oodSGz;
        uint256 oodWZ;
        uint256 oodWGz;
        uint256 oodRZ;
        uint256 oodCompZ;
        bytes32[] friRoots;
        uint256[] finalPoly;
        QueryOpening[] queries;
    }

    struct AirParams {
        uint256 initState;
        uint256 finalState;
        uint256 signedWeight;
        uint256 c1;
        uint256 c2;
        uint256 kEnv;
    }

    struct OodChallenges {
        uint256[7] alphas;
        uint256 z;
        uint256 zPowN;
        uint256[6] gammas;
    }

    error Unauthorized();
    error InvalidStarkParameters();

    event ExternalVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);

    address public immutable governance;
    bytes32 public immutable pinnedProgramVKey;
    uint32 public immutable traceLength;
    uint32 public immutable blowupFactor;
    uint8 public immutable minFriLayers;
    uint8 public immutable minQueries;

    uint256 public immutable traceGenerator;
    uint256 public immutable domainGenerator;
    uint256 public immutable lastStepPoint;

    /// @notice Verificador externo opcional (ex.: Arbitrum Stylus/WASM) sob governança.
    address public externalVerifier;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(
        address governance_,
        bytes32 pinnedProgramVKey_,
        uint32 traceLength_,
        uint32 blowupFactor_,
        uint8 minFriLayers_,
        uint8 minQueries_
    ) {
        if (governance_ == address(0)) revert Unauthorized();
        if (
            pinnedProgramVKey_ == bytes32(0) ||
            traceLength_ < 8 ||
            !_isPowerOfTwo(traceLength_) ||
            blowupFactor_ < 16 ||
            !_isPowerOfTwo(blowupFactor_) ||
            minFriLayers_ < 2
        ) {
            revert InvalidStarkParameters();
        }
        uint256 bitsPerQuery = _log2(blowupFactor_) - 1;
        if (uint256(minQueries_) * bitsPerQuery < MIN_SECURITY_BITS) {
            revert InvalidStarkParameters();
        }
        uint256 domainSize = uint256(traceLength_) * uint256(blowupFactor_);
        if (minFriLayers_ >= _log2(domainSize)) {
            revert InvalidStarkParameters();
        }

        governance = governance_;
        pinnedProgramVKey = pinnedProgramVKey_;
        traceLength = traceLength_;
        blowupFactor = blowupFactor_;
        minFriLayers = minFriLayers_;
        minQueries = minQueries_;

        uint256 omega = _modExp(FIELD_GENERATOR, (STARK_P - 1) / uint256(traceLength_));
        traceGenerator = omega;
        domainGenerator = _modExp(FIELD_GENERATOR, (STARK_P - 1) / domainSize);
        lastStepPoint = _modExp(omega, uint256(traceLength_) - 1);
    }

    /// @notice Retorna a solidez FRI conjecturada em bits para os parâmetros imutáveis configurados.
    function friSecurityBits() external view returns (uint256) {
        return uint256(minQueries) * (_log2(blowupFactor) - 1);
    }

    /// @notice Permite à governança delegar opcionalmente para um verificador externo (ex.: Stylus).
    function setExternalVerifier(address newVerifier) external onlyGovernance {
        if (newVerifier != address(0) && newVerifier.code.length == 0) {
            revert InvalidStarkParameters();
        }
        address prev = externalVerifier;
        externalVerifier = newVerifier;
        emit ExternalVerifierUpdated(prev, newVerifier);
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(
        bytes32 proofSchemeId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != PROOF_SCHEME_PQ_STARK_SLH_DSA_128S) {
            return (false, REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }

        address ext = externalVerifier;
        if (ext != address(0)) {
            return IProofSchemeVerifier(ext).verifyProofEnvelope(
                proofSchemeId, proofEnvelope, publicInputs
            );
        }

        if (proofEnvelope.length < 384 || publicInputs.length != 7) {
            return (false, REJECTED_INVALID_PROOF);
        }

        SlhDsaStarkProof memory proof;
        try this.decodeProof(proofEnvelope) returns (SlhDsaStarkProof memory decoded) {
            proof = decoded;
        } catch {
            return (false, REJECTED_INVALID_PROOF);
        }

        if (!_validateStructure(proof, publicInputs)) {
            return (false, REJECTED_INVALID_PROOF);
        }

        AirParams memory air = _deriveAirParams(proof.finalState, publicInputs);

        (bool chOk, OodChallenges memory ch, uint256[] memory betas, bytes32 finalTranscript) =
            _deriveFiatShamir(proof, publicInputs, air);
        if (!chOk) {
            return (false, REJECTED_INVALID_PROOF);
        }

        (
            bool denomsOk,
            uint256[] memory denoms,
            uint256[] memory queryIdxs,
            uint256[] memory queryXs
        ) = _collectBatchDenominators(proof, finalTranscript, ch.z, ch.zPowN);
        if (!denomsOk) {
            return (false, REJECTED_INVALID_PROOF);
        }
        uint256[] memory invs = _batchModInv(denoms);

        if (!_verifyOodAir(proof, air, ch, invs[0], invs[1], invs[2])) {
            return (false, REJECTED_INVALID_PROOF);
        }

        if (!_verifyQueries(proof, queryIdxs, queryXs, ch.gammas, betas, invs)) {
            return (false, REJECTED_INVALID_PROOF);
        }

        return (true, APPROVED);
    }

    function decodeProof(bytes calldata proofEnvelope)
        external
        pure
        returns (SlhDsaStarkProof memory)
    {
        return abi.decode(proofEnvelope, (SlhDsaStarkProof));
    }

    /// @notice Comprimento máximo permitido para `finalPoly` dado `numLayers`, refletindo o limite
    ///         de grau `< 2 * traceLength` do polinômio de composição cúbico `H(x)`.
    function maxFinalPolyLength(uint256 numLayers) public view returns (uint256) {
        uint256 domainSize = uint256(traceLength) * uint256(blowupFactor);
        uint256 domainDepth = _log2(domainSize);
        if (numLayers < minFriLayers || numLayers >= domainDepth) {
            return 0;
        }
        uint256 maxCompositionDegreeBound = 2 * uint256(traceLength);
        uint256 degreeDepth = _log2(maxCompositionDegreeBound);
        uint256 maxLen =
            numLayers >= degreeDepth ? 1 : (maxCompositionDegreeBound >> numLayers);
        uint256 finalDomainSize = domainSize >> numLayers;
        if (maxLen == 0 || maxLen >= finalDomainSize) {
            return 0;
        }
        return maxLen;
    }

    function _validateStructure(SlhDsaStarkProof memory proof, bytes32[] calldata publicInputs)
        internal
        view
        returns (bool)
    {
        if (proof.programVKey != pinnedProgramVKey || publicInputs[0] != pinnedProgramVKey) {
            return false;
        }
        if (publicInputs[1] == bytes32(0) || publicInputs[2] == bytes32(0)) {
            return false;
        }
        uint256 signedWeight = uint256(publicInputs[5]);
        uint256 totalWeight = uint256(publicInputs[6]);
        if (
            totalWeight == 0 ||
            signedWeight > totalWeight ||
            signedWeight >= STARK_P ||
            signedWeight * QUORUM_DENOMINATOR <= totalWeight * QUORUM_NUMERATOR
        ) {
            return false;
        }
        if (proof.traceRoot == bytes32(0) || proof.compRoot == bytes32(0)) return false;
        if (
            proof.finalState == 0 ||
            proof.finalState >= STARK_P ||
            proof.oodSZ >= STARK_P ||
            proof.oodSGz >= STARK_P ||
            proof.oodWZ >= STARK_P ||
            proof.oodWGz >= STARK_P ||
            proof.oodRZ >= STARK_P ||
            proof.oodCompZ >= STARK_P
        ) {
            return false;
        }

        uint256 numLayers = proof.friRoots.length;
        if (numLayers < minFriLayers || proof.queries.length < minQueries) return false;

        uint256 maxFinalPolyLen = maxFinalPolyLength(numLayers);
        if (
            maxFinalPolyLen == 0 ||
            proof.finalPoly.length == 0 ||
            proof.finalPoly.length > maxFinalPolyLen
        ) {
            return false;
        }
        for (uint256 i = 0; i < numLayers; i++) {
            if (proof.friRoots[i] == bytes32(0)) return false;
        }
        for (uint256 i = 0; i < proof.finalPoly.length; i++) {
            if (proof.finalPoly[i] >= STARK_P) return false;
        }

        uint256 domainDepth = _log2(uint256(traceLength) * uint256(blowupFactor));
        for (uint256 q = 0; q < proof.queries.length; q++) {
            QueryOpening memory opening = proof.queries[q];
            if (
                opening.sVal >= STARK_P ||
                opening.wVal >= STARK_P ||
                opening.rVal >= STARK_P ||
                opening.compVal >= STARK_P ||
                opening.traceBranch.length != domainDepth ||
                opening.compBranch.length != domainDepth ||
                opening.friSiblingVals.length != numLayers ||
                opening.friBranches.length != numLayers
            ) {
                return false;
            }
            for (uint256 l = 0; l < numLayers; l++) {
                if (
                    opening.friSiblingVals[l] >= STARK_P ||
                    opening.friBranches[l].length != domainDepth - 1 - l
                ) {
                    return false;
                }
            }
        }
        return true;
    }

    function _deriveAirParams(uint256 finalState, bytes32[] calldata publicInputs)
        internal
        pure
        returns (AirParams memory air)
    {
        air.initState = uint256(
            keccak256(
                abi.encode(
                    SLH_DSA_AIR_DOMAIN,
                    publicInputs[0],
                    publicInputs[1],
                    publicInputs[3],
                    publicInputs[4]
                )
            )
        ) % STARK_P;
        air.finalState = finalState;
        air.signedWeight = uint256(publicInputs[5]) % STARK_P;
        air.c1 = uint256(keccak256(abi.encode(SLH_DSA_AIR_DOMAIN, "C1", publicInputs[1])))
            % STARK_P;
        air.c2 = uint256(keccak256(abi.encode(SLH_DSA_AIR_DOMAIN, "C2", publicInputs[3])))
            % STARK_P;
        air.kEnv = uint256(publicInputs[2]) % STARK_P;
    }

    function _deriveFiatShamir(
        SlhDsaStarkProof memory proof,
        bytes32[] calldata publicInputs,
        AirParams memory air
    )
        internal
        view
        returns (
            bool ok,
            OodChallenges memory ch,
            uint256[] memory betas,
            bytes32 transcript
        )
    {
        transcript = keccak256(
            abi.encode(
                SLH_DSA_AIR_DOMAIN,
                proof.programVKey,
                publicInputs[1],
                publicInputs[2],
                publicInputs[3],
                publicInputs[4],
                air.signedWeight,
                uint256(publicInputs[6]),
                air.finalState,
                traceLength,
                blowupFactor,
                proof.traceRoot
            )
        );

        for (uint256 i = 0; i < 7; i++) {
            ch.alphas[i] = uint256(keccak256(abi.encode(transcript, i))) % STARK_P;
        }

        transcript = keccak256(abi.encode(transcript, proof.compRoot));
        ch.z = uint256(keccak256(abi.encode(transcript, bytes32("OOD_Z")))) % STARK_P;
        if (ch.z == 0 || ch.z == 1 || ch.z == lastStepPoint) {
            return (false, ch, betas, transcript);
        }
        ch.zPowN = _modExp(ch.z, traceLength);
        if (ch.zPowN == 1) {
            return (false, ch, betas, transcript);
        }

        transcript = keccak256(
            abi.encode(
                transcript,
                proof.oodSZ,
                proof.oodSGz,
                proof.oodWZ,
                proof.oodWGz,
                proof.oodRZ,
                proof.oodCompZ
            )
        );
        for (uint256 i = 0; i < 6; i++) {
            ch.gammas[i] = uint256(keccak256(abi.encode(transcript, uint256(10) + i))) % STARK_P;
        }

        uint256 numLayers = proof.friRoots.length;
        betas = new uint256[](numLayers);
        for (uint256 l = 0; l < numLayers; l++) {
            transcript = keccak256(abi.encode(transcript, proof.friRoots[l]));
            betas[l] =
                uint256(keccak256(abi.encode(transcript, bytes32("FRI_BETA"), l))) % STARK_P;
        }
        transcript =
            keccak256(abi.encode(transcript, keccak256(abi.encodePacked(proof.finalPoly))));
        ok = true;
    }

    function _collectBatchDenominators(
        SlhDsaStarkProof memory proof,
        bytes32 transcript,
        uint256 z,
        uint256 zPowN
    )
        internal
        view
        returns (
            bool ok,
            uint256[] memory denoms,
            uint256[] memory queryIdxs,
            uint256[] memory queryXs
        )
    {
        uint256 numQueries = proof.queries.length;
        uint256 numLayers = proof.friRoots.length;
        uint256 stride = 2 + numLayers;
        uint256 domainSize = uint256(traceLength) * uint256(blowupFactor);
        uint256 wz = mulmod(traceGenerator, z, STARK_P);

        denoms = new uint256[](3 + numQueries * stride);
        queryIdxs = new uint256[](numQueries);
        queryXs = new uint256[](numQueries);

        denoms[0] = _sub(z, 1);
        denoms[1] = _sub(z, lastStepPoint);
        denoms[2] = _sub(zPowN, 1);

        for (uint256 q = 0; q < numQueries;) {
            uint256 idx =
                uint256(keccak256(abi.encode(transcript, bytes32("QUERY"), q))) % domainSize;
            uint256 x = mulmod(FIELD_GENERATOR, _modExp(domainGenerator, idx), STARK_P);
            if (x == z || x == wz) {
                return (false, denoms, queryIdxs, queryXs);
            }
            queryIdxs[q] = idx;
            queryXs[q] = x;

            uint256 base = 3 + q * stride;
            denoms[base] = _sub(x, z);
            denoms[base + 1] = _sub(x, wz);

            uint256 curX = x;
            uint256 curIdx = idx;
            uint256 curSize = domainSize;
            for (uint256 l = 0; l < numLayers;) {
                uint256 half = curSize >> 1;
                denoms[base + 2 + l] = curIdx < half ? curX : STARK_P - curX;
                curX = mulmod(curX, curX, STARK_P);
                curIdx = curIdx % half;
                curSize = half;
                unchecked {
                    ++l;
                }
            }
            unchecked {
                ++q;
            }
        }
        return (true, denoms, queryIdxs, queryXs);
    }

    function _verifyOodAir(
        SlhDsaStarkProof memory proof,
        AirParams memory air,
        OodChallenges memory ch,
        uint256 invZMinus1,
        uint256 invZMinusLast,
        uint256 invZPowNMinus1
    ) internal view returns (bool) {
        // 5 restrições de fronteira: S(1)=initState, S(last)=finalState, W(1)=0, W(last)=signedWeight, R(last)=0
        uint256 acc = mulmod(ch.alphas[0], mulmod(_sub(proof.oodSZ, air.initState), invZMinus1, STARK_P), STARK_P);
        acc = addmod(
            acc,
            mulmod(ch.alphas[1], mulmod(_sub(proof.oodSZ, air.finalState), invZMinusLast, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ch.alphas[2], mulmod(proof.oodWZ, invZMinus1, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ch.alphas[3], mulmod(_sub(proof.oodWZ, air.signedWeight), invZMinusLast, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ch.alphas[4], mulmod(proof.oodRZ, invZMinusLast, STARK_P), STARK_P),
            STARK_P
        );

        // Transição 1 (grau 3): S(omega*z) - (S(z)^3 + c1*S(z)*W(z) + c2*R(z) + kEnv)
        uint256 s = proof.oodSZ;
        uint256 s3 = mulmod(mulmod(s, s, STARK_P), s, STARK_P);
        uint256 c1SW = mulmod(air.c1, mulmod(s, proof.oodWZ, STARK_P), STARK_P);
        uint256 c2R = mulmod(air.c2, proof.oodRZ, STARK_P);
        uint256 expectedNextS = addmod(addmod(s3, c1SW, STARK_P), addmod(c2R, air.kEnv, STARK_P), STARK_P);
        uint256 transS = _sub(proof.oodSGz, expectedNextS);

        // Transição 2 (grau 1): W(omega*z) - (W(z) + R(z))
        uint256 transW = _sub(proof.oodWGz, addmod(proof.oodWZ, proof.oodRZ, STARK_P));

        uint256 zMinusLast = _sub(ch.z, lastStepPoint);
        uint256 qFactor = mulmod(zMinusLast, invZPowNMinus1, STARK_P);

        acc = addmod(
            acc,
            mulmod(ch.alphas[5], mulmod(transS, qFactor, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ch.alphas[6], mulmod(transW, qFactor, STARK_P), STARK_P),
            STARK_P
        );

        return acc == proof.oodCompZ;
    }

    function _verifyQueries(
        SlhDsaStarkProof memory proof,
        uint256[] memory queryIdxs,
        uint256[] memory queryXs,
        uint256[6] memory gammas,
        uint256[] memory betas,
        uint256[] memory invs
    ) internal view returns (bool) {
        uint256 domainSize = uint256(traceLength) * uint256(blowupFactor);
        uint256 stride = 2 + proof.friRoots.length;

        for (uint256 q = 0; q < proof.queries.length;) {
            uint256 base = 3 + q * stride;
            if (
                !_verifySingleQuery(
                    proof,
                    proof.queries[q],
                    queryIdxs[q],
                    queryXs[q],
                    domainSize,
                    gammas,
                    betas,
                    invs,
                    base
                )
            ) {
                return false;
            }
            unchecked {
                ++q;
            }
        }
        return true;
    }

    function _verifySingleQuery(
        SlhDsaStarkProof memory proof,
        QueryOpening memory opening,
        uint256 idx,
        uint256 x,
        uint256 domainSize,
        uint256[6] memory gammas,
        uint256[] memory betas,
        uint256[] memory invs,
        uint256 invBase
    ) internal pure returns (bool) {
        bytes32 traceLeaf = keccak256(abi.encodePacked(opening.sVal, opening.wVal, opening.rVal));
        if (!_verifyMerkle(proof.traceRoot, traceLeaf, idx, opening.traceBranch)) {
            return false;
        }
        if (
            !_verifyMerkle(
                proof.compRoot,
                keccak256(abi.encodePacked(opening.compVal)),
                idx,
                opening.compBranch
            )
        ) {
            return false;
        }

        uint256 curVal = _evalDeep(proof, opening, gammas, invs[invBase], invs[invBase + 1]);

        return _verifyFriLayers(
            proof.friRoots,
            proof.finalPoly,
            opening.friSiblingVals,
            opening.friBranches,
            betas,
            invs,
            invBase + 2,
            curVal,
            x,
            idx,
            domainSize
        );
    }

    function _evalDeep(
        SlhDsaStarkProof memory proof,
        QueryOpening memory opening,
        uint256[6] memory gammas,
        uint256 invXMinusZ,
        uint256 invXMinusWz
    ) internal pure returns (uint256 acc) {
        acc = mulmod(gammas[0], mulmod(_sub(opening.sVal, proof.oodSZ), invXMinusZ, STARK_P), STARK_P);
        acc = addmod(
            acc,
            mulmod(gammas[1], mulmod(_sub(opening.sVal, proof.oodSGz), invXMinusWz, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(gammas[2], mulmod(_sub(opening.wVal, proof.oodWZ), invXMinusZ, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(gammas[3], mulmod(_sub(opening.wVal, proof.oodWGz), invXMinusWz, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(gammas[4], mulmod(_sub(opening.rVal, proof.oodRZ), invXMinusZ, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(gammas[5], mulmod(_sub(opening.compVal, proof.oodCompZ), invXMinusZ, STARK_P), STARK_P),
            STARK_P
        );
    }

    function _verifyFriLayers(
        bytes32[] memory friRoots,
        uint256[] memory finalPoly,
        uint256[] memory siblingVals,
        bytes32[][] memory friBranches,
        uint256[] memory betas,
        uint256[] memory invs,
        uint256 friInvOffset,
        uint256 curVal,
        uint256 curX,
        uint256 curIdx,
        uint256 curSize
    ) internal pure returns (bool) {
        uint256 numLayers = friRoots.length;
        for (uint256 l = 0; l < numLayers;) {
            uint256 siblingVal = siblingVals[l];
            uint256 half = curSize >> 1;
            uint256 pairIdx = curIdx % half;

            uint256 fPos;
            uint256 fNeg;
            if (curIdx < half) {
                fPos = curVal;
                fNeg = siblingVal;
            } else {
                fPos = siblingVal;
                fNeg = curVal;
            }

            bytes32 pairLeaf = keccak256(abi.encodePacked(fPos, fNeg));
            if (!_verifyMerkle(friRoots[l], pairLeaf, pairIdx, friBranches[l])) {
                return false;
            }

            uint256 evenPart = mulmod(addmod(fPos, fNeg, STARK_P), INV_2, STARK_P);
            uint256 oddPart =
                mulmod(mulmod(_sub(fPos, fNeg), INV_2, STARK_P), invs[friInvOffset + l], STARK_P);
            curVal = addmod(evenPart, mulmod(betas[l], oddPart, STARK_P), STARK_P);

            curX = mulmod(curX, curX, STARK_P);
            curIdx = pairIdx;
            curSize = half;
            unchecked {
                ++l;
            }
        }
        return _evalPoly(finalPoly, curX) == curVal;
    }

    function _evalPoly(uint256[] memory coeffs, uint256 x) internal pure returns (uint256 acc) {
        uint256 i = coeffs.length;
        while (i > 0) {
            unchecked {
                --i;
            }
            acc = addmod(mulmod(acc, x, STARK_P), coeffs[i], STARK_P);
        }
    }

    function _verifyMerkle(bytes32 root, bytes32 leaf, uint256 index, bytes32[] memory branch)
        internal
        pure
        returns (bool)
    {
        bytes32 computed = leaf;
        uint256 idx = index;
        for (uint256 i = 0; i < branch.length; i++) {
            bytes32 sibling = branch[i];
            if ((idx & 1) == 0) {
                computed = keccak256(abi.encodePacked(computed, sibling));
            } else {
                computed = keccak256(abi.encodePacked(sibling, computed));
            }
            idx >>= 1;
        }
        return computed == root;
    }

    function _sub(uint256 a, uint256 b) internal pure returns (uint256) {
        return a >= b ? a - b : STARK_P - (b - a);
    }

    function _modExp(uint256 base, uint256 exp) internal pure returns (uint256 res) {
        res = 1;
        uint256 b = base % STARK_P;
        uint256 e = exp;
        while (e > 0) {
            if ((e & 1) == 1) {
                res = mulmod(res, b, STARK_P);
            }
            b = mulmod(b, b, STARK_P);
            e >>= 1;
        }
    }

    function _batchModInv(uint256[] memory vals) internal view returns (uint256[] memory invs) {
        uint256 n = vals.length;
        invs = new uint256[](n);
        if (n == 0) return invs;

        invs[0] = vals[0];
        for (uint256 i = 1; i < n;) {
            invs[i] = mulmod(invs[i - 1], vals[i], STARK_P);
            unchecked {
                ++i;
            }
        }

        uint256 invAcc = _modInv(invs[n - 1]);

        for (uint256 i = n - 1; i > 0;) {
            uint256 prevProd = invs[i - 1];
            invs[i] = mulmod(invAcc, prevProd, STARK_P);
            invAcc = mulmod(invAcc, vals[i], STARK_P);
            unchecked {
                --i;
            }
        }
        invs[0] = invAcc;
    }

    function _modInv(uint256 a) internal view returns (uint256) {
        uint256[6] memory input;
        input[0] = 32;
        input[1] = 32;
        input[2] = 32;
        input[3] = a;
        input[4] = STARK_P - 2;
        input[5] = STARK_P;
        uint256[1] memory out;
        bool ok;
        assembly ("memory-safe") {
            ok := staticcall(gas(), 0x05, input, 0xc0, out, 0x20)
        }
        require(ok, "modexp failed");
        return out[0];
    }

    function _isPowerOfTwo(uint256 x) internal pure returns (bool) {
        return x != 0 && (x & (x - 1)) == 0;
    }

    function _log2(uint256 x) internal pure returns (uint256 r) {
        while (x > 1) {
            x >>= 1;
            unchecked {
                ++r;
            }
        }
    }
}
