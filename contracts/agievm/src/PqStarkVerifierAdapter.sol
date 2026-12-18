// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IBoundProofSchemeVerifier, IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Verificador STARK pós-quântico baseado em hash (`PROOF_SCHEME_PQ_STARK_HASH`) atrás da
///         interface `IBoundProofSchemeVerifier`.
/// @dev Executa verificação algébrica completa sobre o corpo primo Stark de 251 bits
///      (`p = 2^251 + 17 * 2^192 + 1`):
///      1. Compromissos Merkle do trace de execução (`traceRoot`) e do polinômio de composição (`compRoot`).
///      2. Restrições AIR de fronteira e transição cúbica vinculando `pinnedImageId` e `publicInputs`.
///      3. Verificação out-of-domain (OOD) de `T(z)`, `T(omega * z)` e `H(z)` sob Fiat-Shamir.
///      4. Composição DEEP e múltiplas rodadas de dobramento FRI (`friRoots`) até o polinômio final.
///      Suporta delegação opcional sob governança para um verificador externo (ex.: Arbitrum Stylus).
contract PqStarkVerifierAdapter is IBoundProofSchemeVerifier {
    bytes32 public constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    /// @notice Corpo primo Stark de 251 bits: p = 2^251 + 17 * 2^192 + 1 (subgrupo suave 2^192).
    uint256 public constant STARK_P = 0x0800000000000011000000000000000000000000000000000000000000000001;

    /// @notice Gerador multiplicativo de F_p^* e deslocamento de coset LDE.
    uint256 internal constant FIELD_GENERATOR = 3;

    /// @notice Inverso modular de 2 em F_p: (p + 1) / 2.
    uint256 internal constant INV_2 = 0x0400000000000008800000000000000000000000000000000000000000000001;

    /// @notice Piso mínimo de solidez conjecturada em bits exigido para parâmetros FRI.
    uint256 public constant MIN_SECURITY_BITS = 96;

    struct QueryOpening {
        uint256 traceVal;
        bytes32[] traceBranch;
        uint256 compVal;
        bytes32[] compBranch;
        uint256[] friSiblingVals;
        bytes32[][] friBranches;
    }

    struct StarkProof {
        bytes32 imageId;
        uint256 finalState;
        bytes32 traceRoot;
        bytes32 compRoot;
        uint256 oodTraceZ;
        uint256 oodTraceGz;
        uint256 oodCompZ;
        bytes32[] friRoots;
        uint256[] finalPoly;
        QueryOpening[] queries;
    }

    error Unauthorized();
    error InvalidStarkParameters();

    event ExternalVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);

    /// @notice Autoridade de governança.
    address public immutable governance;

    /// @notice Identificador de imagem / hash do programa AIR fixado.
    bytes32 public immutable pinnedImageId;

    /// @notice Comprimento do trace de execução (potência de 2, >= 8).
    uint32 public immutable traceLength;

    /// @notice Fator de blowup LDE (potência de 2, >= 16).
    uint32 public immutable blowupFactor;

    /// @notice Número mínimo de camadas de dobramento FRI exigidas.
    uint8 public immutable minFriLayers;

    /// @notice Número mínimo de consultas FRI independentes exigidas.
    uint8 public immutable minQueries;

    /// @notice Raiz primitiva de ordem `traceLength` (`omega`) e de ordem `domainSize` (`eta`).
    uint256 public immutable traceGenerator;
    uint256 public immutable domainGenerator;
    uint256 public immutable lastStepPoint;

    /// @notice Verificador externo opcional (ex.: contrato Stylus/pré-compilado) sob governança.
    address public externalVerifier;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(
        address governance_,
        bytes32 pinnedImageId_,
        uint32 traceLength_,
        uint32 blowupFactor_,
        uint8 minFriLayers_,
        uint8 minQueries_
    ) {
        if (governance_ == address(0)) revert Unauthorized();
        if (
            pinnedImageId_ == bytes32(0) || traceLength_ < 8 || !_isPowerOfTwo(traceLength_) || blowupFactor_ < 16
                || !_isPowerOfTwo(blowupFactor_) || minFriLayers_ < 2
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
        pinnedImageId = pinnedImageId_;
        traceLength = traceLength_;
        blowupFactor = blowupFactor_;
        minFriLayers = minFriLayers_;
        minQueries = minQueries_;

        uint256 omega = _modExp(FIELD_GENERATOR, (STARK_P - 1) / uint256(traceLength_));
        traceGenerator = omega;
        domainGenerator = _modExp(FIELD_GENERATOR, (STARK_P - 1) / domainSize);
        lastStepPoint = _modExp(omega, uint256(traceLength_) - 1);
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
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        return _verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }

    /// @inheritdoc IBoundProofSchemeVerifier
    function verifyBoundProofEnvelope(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 modelId,
        bytes calldata proofEnvelope,
        bytes32[] calldata publicInputs
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (
            publicInputs.length != 2 || uint256(publicInputs[0]) != uint256(actionDigest) % STARK_P
                || uint256(publicInputs[1]) != uint256(modelId) % STARK_P
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        return _verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
    }

    function _verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }

        address ext = externalVerifier;
        if (ext != address(0)) {
            return IProofSchemeVerifier(ext).verifyProofEnvelope(proofSchemeId, proofEnvelope, publicInputs);
        }

        if (proofEnvelope.length < 320 || publicInputs.length != 2) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        StarkProof memory proof;
        try this.decodeStarkProof(proofEnvelope) returns (StarkProof memory decodedProof) {
            proof = decodedProof;
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (!_validateStructure(proof)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        uint256 x0 = uint256(publicInputs[0]) % STARK_P;
        uint256 cStep = uint256(publicInputs[1]) % STARK_P;
        uint256 kImg = uint256(proof.imageId) % STARK_P;

        // Verifica que `finalState` satisfaz a evolução determinística da AIR a partir das entradas públicas.
        if (proof.finalState != _computeExpectedFinalState(x0, cStep, kImg)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 1. Transcrição Fiat-Shamir e derivação de desafios de composição + ponto OOD z.
        bytes32 transcript = keccak256(
            abi.encode(
                PQ_STARK_DOMAIN, proof.imageId, x0, cStep, proof.finalState, traceLength, blowupFactor, proof.traceRoot
            )
        );

        uint256 alpha0 = uint256(keccak256(abi.encode(transcript, uint256(0)))) % STARK_P;
        uint256 alpha1 = uint256(keccak256(abi.encode(transcript, uint256(1)))) % STARK_P;
        uint256 alpha2 = uint256(keccak256(abi.encode(transcript, uint256(2)))) % STARK_P;

        transcript = keccak256(abi.encode(transcript, proof.compRoot));
        uint256 z = uint256(keccak256(abi.encode(transcript, bytes32("OOD_Z")))) % STARK_P;
        if (z == 0 || z == 1 || z == lastStepPoint) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        uint256 zPowN = _modExp(z, traceLength);
        if (zPowN == 1) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 2. Derivação dos coeficientes DEEP e desafios de dobramento FRI (beta_0 .. beta_{L-1}).
        transcript = keccak256(abi.encode(transcript, proof.oodTraceZ, proof.oodTraceGz, proof.oodCompZ));
        uint256[3] memory gammas = [
            uint256(keccak256(abi.encode(transcript, uint256(10)))) % STARK_P,
            uint256(keccak256(abi.encode(transcript, uint256(11)))) % STARK_P,
            uint256(keccak256(abi.encode(transcript, uint256(12)))) % STARK_P
        ];

        uint256 numLayers = proof.friRoots.length;
        uint256[] memory betas = new uint256[](numLayers);
        for (uint256 l = 0; l < numLayers; l++) {
            transcript = keccak256(abi.encode(transcript, proof.friRoots[l]));
            betas[l] = uint256(keccak256(abi.encode(transcript, bytes32("FRI_BETA"), l))) % STARK_P;
        }
        transcript = keccak256(abi.encode(transcript, keccak256(abi.encodePacked(proof.finalPoly))));

        // 3. Inversão modular em lote de Montgomery (única chamada ao pré-compilado 0x05 por verificação).
        (bool denomsOk, uint256[] memory denoms, uint256[] memory queryIdxs, uint256[] memory queryXs) =
            _collectBatchDenominators(proof, transcript, z, zPowN);
        if (!denomsOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        uint256[] memory invs = _batchModInv(denoms);

        // 4. Verificação algébrica out-of-domain (OOD) das restrições AIR de fronteira e transição.
        if (!_verifyOodAir(proof, x0, cStep, kImg, alpha0, alpha1, alpha2, z, invs[0], invs[1], invs[2])) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // 5. Verificação de todas as consultas: aberturas Merkle + DEEP + dobramento FRI + polinômio final.
        if (!_verifyQueries(proof, queryIdxs, queryXs, gammas, betas, invs)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function decodeStarkProof(bytes calldata proofEnvelope) external pure returns (StarkProof memory) {
        return abi.decode(proofEnvelope, (StarkProof));
    }

    /// @notice Retorna o comprimento máximo permitido para `finalPoly` (número de coeficientes)
    ///         dado `numLayers`, refletindo o limite estrito de grau `< 2 * traceLength` do
    ///         polinômio de composição cúbico `H(x)` sem divisão em chunks.
    /// @dev Retorna 0 quando `numLayers` é inválido ou quando o limite atingiria `finalDomainSize`.
    function maxFinalPolyLength(uint256 numLayers) public view returns (uint256) {
        uint256 domainSize = uint256(traceLength) * uint256(blowupFactor);
        uint256 domainDepth = _log2(domainSize);
        if (numLayers < minFriLayers || numLayers >= domainDepth) {
            return 0;
        }
        uint256 maxCompositionDegreeBound = 2 * uint256(traceLength);
        uint256 degreeDepth = _log2(maxCompositionDegreeBound);
        uint256 maxLen = numLayers >= degreeDepth ? 1 : (maxCompositionDegreeBound >> numLayers);
        uint256 finalDomainSize = domainSize >> numLayers;
        if (maxLen == 0 || maxLen >= finalDomainSize) {
            return 0;
        }
        return maxLen;
    }

    function _validateStructure(StarkProof memory proof) internal view returns (bool) {
        if (pinnedImageId != bytes32(0) && proof.imageId != pinnedImageId) return false;
        if (proof.traceRoot == bytes32(0) || proof.compRoot == bytes32(0)) return false;
        if (
            proof.finalState >= STARK_P || proof.oodTraceZ >= STARK_P || proof.oodTraceGz >= STARK_P
                || proof.oodCompZ >= STARK_P
        ) {
            return false;
        }
        uint256 numLayers = proof.friRoots.length;
        if (numLayers < minFriLayers || proof.queries.length < minQueries) return false;

        uint256 maxFinalPolyLen = maxFinalPolyLength(numLayers);
        if (maxFinalPolyLen == 0 || proof.finalPoly.length == 0 || proof.finalPoly.length > maxFinalPolyLen) {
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
                opening.traceVal >= STARK_P || opening.compVal >= STARK_P || opening.traceBranch.length != domainDepth
                    || opening.compBranch.length != domainDepth || opening.friSiblingVals.length != numLayers
                    || opening.friBranches.length != numLayers
            ) {
                return false;
            }
            for (uint256 l = 0; l < numLayers; l++) {
                if (opening.friSiblingVals[l] >= STARK_P || opening.friBranches[l].length != domainDepth - 1 - l) {
                    return false;
                }
            }
        }
        return true;
    }

    function _computeExpectedFinalState(uint256 x0, uint256 cStep, uint256 kImg) internal view returns (uint256 s) {
        s = x0;
        uint256 steps = uint256(traceLength) - 1;
        for (uint256 i = 0; i < steps; i++) {
            uint256 s2 = mulmod(s, s, STARK_P);
            uint256 s3 = mulmod(s2, s, STARK_P);
            uint256 cs = mulmod(cStep, s, STARK_P);
            s = addmod(addmod(s3, cs, STARK_P), kImg, STARK_P);
        }
    }

    function _collectBatchDenominators(StarkProof memory proof, bytes32 transcript, uint256 z, uint256 zPowN)
        internal
        view
        returns (bool ok, uint256[] memory denoms, uint256[] memory queryIdxs, uint256[] memory queryXs)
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
            uint256 idx = uint256(keccak256(abi.encode(transcript, bytes32("QUERY"), q))) % domainSize;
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
        StarkProof memory proof,
        uint256 x0,
        uint256 cStep,
        uint256 kImg,
        uint256 alpha0,
        uint256 alpha1,
        uint256 alpha2,
        uint256 z,
        uint256 invZMinus1,
        uint256 invZMinusLast,
        uint256 invZPowNMinus1
    ) internal view returns (bool) {
        // b0 = (T(z) - x0) / (z - 1)
        uint256 b0 = mulmod(_sub(proof.oodTraceZ, x0), invZMinus1, STARK_P);

        // b1 = (T(z) - finalState) / (z - omega^{N-1})
        uint256 zMinusLast = _sub(z, lastStepPoint);
        uint256 b1 = mulmod(_sub(proof.oodTraceZ, proof.finalState), invZMinusLast, STARK_P);

        // trans = T(omega * z) - (T(z)^3 + cStep * T(z) + kImg)
        uint256 tz = proof.oodTraceZ;
        uint256 tz3 = mulmod(mulmod(tz, tz, STARK_P), tz, STARK_P);
        uint256 expectedNext = addmod(addmod(tz3, mulmod(cStep, tz, STARK_P), STARK_P), kImg, STARK_P);
        uint256 trans = _sub(proof.oodTraceGz, expectedNext);

        // qTrans = trans * (z - omega^{N-1}) / (z^N - 1)
        uint256 qTrans = mulmod(mulmod(trans, zMinusLast, STARK_P), invZPowNMinus1, STARK_P);

        uint256 expectedHz = addmod(
            addmod(mulmod(alpha0, b0, STARK_P), mulmod(alpha1, b1, STARK_P), STARK_P),
            mulmod(alpha2, qTrans, STARK_P),
            STARK_P
        );
        return expectedHz == proof.oodCompZ;
    }

    function _verifyQueries(
        StarkProof memory proof,
        uint256[] memory queryIdxs,
        uint256[] memory queryXs,
        uint256[3] memory gammas,
        uint256[] memory betas,
        uint256[] memory invs
    ) internal view returns (bool) {
        uint256 domainSize = uint256(traceLength) * uint256(blowupFactor);
        uint256 stride = 2 + proof.friRoots.length;

        for (uint256 q = 0; q < proof.queries.length;) {
            uint256 base = 3 + q * stride;
            if (!_verifySingleQuery(
                    proof, proof.queries[q], queryIdxs[q], queryXs[q], domainSize, gammas, betas, invs, base
                )) {
                return false;
            }
            unchecked {
                ++q;
            }
        }
        return true;
    }

    function _verifySingleQuery(
        StarkProof memory proof,
        QueryOpening memory opening,
        uint256 idx,
        uint256 x,
        uint256 domainSize,
        uint256[3] memory gammas,
        uint256[] memory betas,
        uint256[] memory invs,
        uint256 invBase
    ) internal pure returns (bool) {
        if (!_verifyMerkle(proof.traceRoot, keccak256(abi.encodePacked(opening.traceVal)), idx, opening.traceBranch)) {
            return false;
        }
        if (!_verifyMerkle(proof.compRoot, keccak256(abi.encodePacked(opening.compVal)), idx, opening.compBranch)) {
            return false;
        }

        uint256 curVal = _evalDeep(
            opening.traceVal,
            opening.compVal,
            proof.oodTraceZ,
            proof.oodTraceGz,
            proof.oodCompZ,
            gammas,
            invs[invBase],
            invs[invBase + 1]
        );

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
        uint256 traceVal,
        uint256 compVal,
        uint256 oodTraceZ,
        uint256 oodTraceGz,
        uint256 oodCompZ,
        uint256[3] memory gammas,
        uint256 invXMinusZ,
        uint256 invXMinusWz
    ) internal pure returns (uint256) {
        uint256 d0 = mulmod(_sub(traceVal, oodTraceZ), invXMinusZ, STARK_P);
        uint256 d1 = mulmod(_sub(traceVal, oodTraceGz), invXMinusWz, STARK_P);
        uint256 d2 = mulmod(_sub(compVal, oodCompZ), invXMinusZ, STARK_P);
        return addmod(
            addmod(mulmod(gammas[0], d0, STARK_P), mulmod(gammas[1], d1, STARK_P), STARK_P),
            mulmod(gammas[2], d2, STARK_P),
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
            uint256 oddPart = mulmod(mulmod(_sub(fPos, fNeg), INV_2, STARK_P), invs[friInvOffset + l], STARK_P);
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

    /// @notice Inversão modular em lote de Montgomery sobre `STARK_P` usando apenas
    ///         uma chamada ao pré-compilado `0x05` (`modexp`).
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
        // Pequeno Teorema de Fermat: a^(p - 2) mod p (usa pré-compilado modexp 0x05 para baixo gas).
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
