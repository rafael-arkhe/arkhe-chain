// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Verificador STARK pós-quântico completo em Solidity sobre o corpo primo Goldilocks
///         (`p = 2^64 - 2^32 + 1`) com compromisso Merkle SHA-256 posicional, transcrição
///         Fiat-Shamir determinística, restrições AIR de transição (grau 2) e fronteira,
///         consistência OOD/DEEP e dobra FRI multi-rodada.
/// @dev Formato binário canônico idêntico ao verificador `no_std` em CosmWasm (`proof-scheme-router`):
///      - Cabeçalho (164 bytes):
///        `imageId(32) || logTraceLen(1) || logBlowup(1) || numQueries(1) || version(1) ||`
///        `finalA(8) || finalB(8) || traceRoot(32) || compRoot(32) ||`
///        `oodA(8) || oodANext(8) || oodB(8) || oodBNext(8) || oodComp(8) || friFinalValue(8)`
///      - Raízes das camadas FRI (`logTraceLen * 32` bytes)
///      - Aberturas de consultas FRI (`numQueries` consultas sequenciais)
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    bytes public constant PQ_STARK_DOMAIN = "ARKHE-PQ-STARK-FRI-V1";

    /// @notice Primo Goldilocks `p = 2^64 - 2^32 + 1`.
    uint256 public constant GOLDILOCKS_P = 18446744069414584321;

    /// @notice Raiz primitiva de ordem `2^32` em `F_p`: `7^((p-1)/2^32) mod p`.
    uint256 internal constant OMEGA_32 = 1753635133440165772;

    /// @notice Deslocamento de coset LDE disjunto do subgrupo de traço (`g = 7`).
    uint256 internal constant COSET_SHIFT = 7;

    /// @notice Inverso multiplicativo de 2 em `F_p`: `(p + 1) / 2`.
    uint256 internal constant INV_2 = 9223372034707292161;

    uint256 internal constant HEADER_BYTES = 164;
    uint8 internal constant PROTOCOL_VERSION = 1;
    uint8 internal constant MAX_LOG_TRACE_LEN = 12;
    uint8 internal constant MAX_LOG_BLOWUP = 5;

    error InvalidVerifyingKey();

    /// @notice Identificador de imagem do circuito STARK fixado por governança.
    bytes32 public immutable pinnedImageId;

    /// @notice Número mínimo de camadas de dobra FRI (`log2(traceLen)`).
    uint8 public immutable minFriLayers;

    /// @notice Número mínimo de consultas FRI de abertura Merkle.
    uint8 public immutable minFriQueries;

    /// @notice Fator mínimo de expansão LDE (`log2(blowup)`).
    uint8 public immutable minLogBlowup;

    struct StarkHeader {
        bytes32 imageId;
        uint8 logTraceLen;
        uint8 logBlowup;
        uint8 numQueries;
        uint8 version;
        uint64 finalA;
        uint64 finalB;
        bytes32 traceRoot;
        bytes32 compRoot;
        uint64 oodA;
        uint64 oodANext;
        uint64 oodB;
        uint64 oodBNext;
        uint64 oodComp;
        uint64 friFinalValue;
    }

    struct TranscriptContext {
        bytes32 state;
        uint256 alpha;
        uint256 z;
        uint256 beta;
        uint256 omegaTrace;
        uint256 omegaDomain;
        uint256 traceLen;
        uint256 domainSize;
        uint8 logDomainLen;
    }

    constructor(bytes32 pinnedImageId_, uint8 minFriLayers_) {
        if (pinnedImageId_ == bytes32(0)) {
            revert InvalidVerifyingKey();
        }
        pinnedImageId = pinnedImageId_;
        minFriLayers = minFriLayers_ == 0 ? 3 : minFriLayers_;
        minFriQueries = 4;
        minLogBlowup = 2;
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (publicInputs.length == 0 || proofEnvelope.length < HEADER_BYTES) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (bool hdrOk, StarkHeader memory hdr) = _parseHeader(proofEnvelope);
        if (!hdrOk) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (pinnedImageId != bytes32(0) && hdr.imageId != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (
            hdr.version != PROTOCOL_VERSION || hdr.logTraceLen < minFriLayers || hdr.logTraceLen > MAX_LOG_TRACE_LEN
                || hdr.logBlowup < minLogBlowup || hdr.logBlowup > MAX_LOG_BLOWUP || hdr.numQueries < minFriQueries
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        uint8 logDomainLen = hdr.logTraceLen + hdr.logBlowup;
        if (proofEnvelope.length != _expectedProofLength(hdr.logTraceLen, logDomainLen, hdr.numQueries)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Deriva entradas de fronteira iniciais e hash canônico de `publicInputs`.
        uint256 initA = uint256(publicInputs[0]) % GOLDILOCKS_P;
        uint256 initB = uint256(publicInputs[publicInputs.length > 1 ? 1 : 0]) % GOLDILOCKS_P;
        bytes32 publicInputsHash = _hashPublicInputs(publicInputs);

        // Executa transcrição Fiat-Shamir e verifica consistência AIR + OOD em `z`.
        TranscriptContext memory ctx;
        ctx.logDomainLen = logDomainLen;
        ctx.traceLen = uint256(1) << hdr.logTraceLen;
        ctx.domainSize = uint256(1) << logDomainLen;
        ctx.omegaTrace = _rootOfUnity(hdr.logTraceLen);
        ctx.omegaDomain = _rootOfUnity(logDomainLen);

        ctx.state = sha256(
            abi.encodePacked(
                PQ_STARK_DOMAIN,
                hdr.imageId,
                publicInputsHash,
                hdr.logTraceLen,
                hdr.logBlowup,
                hdr.numQueries,
                hdr.finalA,
                hdr.finalB,
                hdr.traceRoot
            )
        );
        ctx.alpha = _squeezeField(ctx.state, "alpha");

        ctx.state = sha256(abi.encodePacked(ctx.state, "comp", hdr.compRoot));
        ctx.z = _squeezeOodZ(ctx.state, ctx.traceLen, ctx.domainSize);

        // Verifica todas as restrições AIR (transição grau 2 + 4 fronteiras) em `z`.
        if (!_verifyAirOodConsistency(hdr, ctx, initA, initB)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        ctx.state =
            sha256(abi.encodePacked(ctx.state, "ood", hdr.oodA, hdr.oodANext, hdr.oodB, hdr.oodBNext, hdr.oodComp));
        ctx.beta = _squeezeField(ctx.state, "beta");

        // Lê raízes das camadas FRI e deriva desafios de dobra `gamma_r`.
        uint256 numRounds = hdr.logTraceLen;
        bytes32[] memory friRoots = new bytes32[](numRounds);
        uint256[] memory gammas = new uint256[](numRounds);
        uint256 offset = HEADER_BYTES;
        for (uint256 r = 0; r < numRounds; r++) {
            bytes32 root = _readBytes32(proofEnvelope, offset);
            if (root == bytes32(0)) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
            friRoots[r] = root;
            ctx.state = sha256(abi.encodePacked(ctx.state, "fri_layer", uint8(r), root));
            gammas[r] = _squeezeField(ctx.state, "gamma");
            offset += 32;
        }

        ctx.state = sha256(abi.encodePacked(ctx.state, "fri_final", hdr.friFinalValue));

        // Verifica cada consulta FRI: abertura de traço, composição, quociente DEEP e dobra multi-rodada.
        for (uint256 q = 0; q < hdr.numQueries; q++) {
            uint256 queryIdx = _squeezeQueryIndex(ctx.state, uint32(q), ctx.domainSize);
            (bool queryOk, uint256 nextOffset) =
                _verifySingleQuery(proofEnvelope, offset, queryIdx, hdr, ctx, friRoots, gammas);
            if (!queryOk) {
                return (false, ReasonCodes.REJECTED_INVALID_PROOF);
            }
            offset = nextOffset;
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _parseHeader(bytes calldata data) internal pure returns (bool ok, StarkHeader memory hdr) {
        hdr.imageId = _readBytes32(data, 0);
        hdr.logTraceLen = uint8(data[32]);
        hdr.logBlowup = uint8(data[33]);
        hdr.numQueries = uint8(data[34]);
        hdr.version = uint8(data[35]);
        hdr.finalA = _readU64(data, 36);
        hdr.finalB = _readU64(data, 44);
        hdr.traceRoot = _readBytes32(data, 52);
        hdr.compRoot = _readBytes32(data, 84);
        hdr.oodA = _readU64(data, 116);
        hdr.oodANext = _readU64(data, 124);
        hdr.oodB = _readU64(data, 132);
        hdr.oodBNext = _readU64(data, 140);
        hdr.oodComp = _readU64(data, 148);
        hdr.friFinalValue = _readU64(data, 156);

        if (
            hdr.traceRoot == bytes32(0) || hdr.compRoot == bytes32(0) || hdr.finalA >= GOLDILOCKS_P
                || hdr.finalB >= GOLDILOCKS_P || hdr.oodA >= GOLDILOCKS_P || hdr.oodANext >= GOLDILOCKS_P
                || hdr.oodB >= GOLDILOCKS_P || hdr.oodBNext >= GOLDILOCKS_P || hdr.oodComp >= GOLDILOCKS_P
                || hdr.friFinalValue >= GOLDILOCKS_P
        ) {
            return (false, hdr);
        }
        return (true, hdr);
    }

    function _expectedProofLength(uint8 logTraceLen, uint8 logDomainLen, uint8 numQueries)
        internal
        pure
        returns (uint256)
    {
        uint256 rootsBytes = uint256(logTraceLen) * 32;
        uint256 queryBytes = (16 + uint256(logDomainLen) * 32) + (8 + uint256(logDomainLen) * 32);
        for (uint256 r = 0; r < logTraceLen; r++) {
            uint256 depth = uint256(logDomainLen) - r;
            queryBytes += 8 + depth * 64;
        }
        return HEADER_BYTES + rootsBytes + uint256(numQueries) * queryBytes;
    }

    function _verifyAirOodConsistency(
        StarkHeader memory hdr,
        TranscriptContext memory ctx,
        uint256 initA,
        uint256 initB
    ) internal pure returns (bool) {
        uint256 z = ctx.z;
        uint256 omegaLast = _pow(ctx.omegaTrace, ctx.traceLen - 1);

        // Restrições de transição grau 2:
        // T0(z) = a(w*z) - b(z)
        // T1(z) = b(w*z) - (a(z)^2 + b(z) + 1)
        uint256 t0 = _sub(hdr.oodANext, hdr.oodB);
        uint256 aSq = _mul(hdr.oodA, hdr.oodA);
        uint256 rhs = _add(_add(aSq, hdr.oodB), 1);
        uint256 t1 = _sub(hdr.oodBNext, rhs);

        // Polinômio de anulamento de transição: Z_trans(z) = (z^N - 1) / (z - omega^(N-1)).
        uint256 zPowNMinus1 = _sub(_pow(z, ctx.traceLen), 1);
        uint256 zMinusLast = _sub(z, omegaLast);
        if (zPowNMinus1 == 0 || zMinusLast == 0) {
            return false;
        }
        uint256 zTrans = _mul(zPowNMinus1, _inv(zMinusLast));

        uint256 transQuotient = _mul(_add(t0, _mul(ctx.alpha, t1)), _inv(zTrans));

        // Restrições de fronteira em x = 1 e x = omega^(N-1).
        uint256 invZMinus1 = _inv(_sub(z, 1));
        uint256 invZMinusLast = _inv(zMinusLast);
        uint256 b0 = _mul(_sub(hdr.oodA, initA), invZMinus1);
        uint256 b1 = _mul(_sub(hdr.oodB, initB), invZMinus1);
        uint256 b2 = _mul(_sub(hdr.oodA, hdr.finalA), invZMinusLast);
        uint256 b3 = _mul(_sub(hdr.oodB, hdr.finalB), invZMinusLast);

        uint256 a2 = _mul(ctx.alpha, ctx.alpha);
        uint256 a3 = _mul(a2, ctx.alpha);
        uint256 a4 = _mul(a3, ctx.alpha);
        uint256 a5 = _mul(a4, ctx.alpha);

        uint256 expectedComp =
            _add(transQuotient, _add(_add(_mul(a2, b0), _mul(a3, b1)), _add(_mul(a4, b2), _mul(a5, b3))));

        return expectedComp == hdr.oodComp;
    }

    function _verifySingleQuery(
        bytes calldata proof,
        uint256 offset,
        uint256 queryIdx,
        StarkHeader memory hdr,
        TranscriptContext memory ctx,
        bytes32[] memory friRoots,
        uint256[] memory gammas
    ) internal pure returns (bool ok, uint256 nextOffset) {
        // 1. Verifica abertura Merkle do traço `(traceA, traceB)` em `queryIdx`.
        uint64 traceA = _readU64(proof, offset);
        uint64 traceB = _readU64(proof, offset + 8);
        offset += 16;
        if (traceA >= GOLDILOCKS_P || traceB >= GOLDILOCKS_P) {
            return (false, offset);
        }
        bytes32 traceLeaf = sha256(abi.encodePacked(uint8(0x00), traceA, traceB));
        if (!_verifyMerklePath(proof, offset, ctx.logDomainLen, queryIdx, traceLeaf, hdr.traceRoot)) {
            return (false, offset);
        }
        offset += uint256(ctx.logDomainLen) * 32;

        // 2. Verifica abertura Merkle do polinômio de composição `compVal` em `queryIdx`.
        uint64 compVal = _readU64(proof, offset);
        offset += 8;
        if (compVal >= GOLDILOCKS_P) {
            return (false, offset);
        }
        bytes32 compLeaf = sha256(abi.encodePacked(uint8(0x00), compVal));
        if (!_verifyMerklePath(proof, offset, ctx.logDomainLen, queryIdx, compLeaf, hdr.compRoot)) {
            return (false, offset);
        }
        offset += uint256(ctx.logDomainLen) * 32;

        // 3. Computa o quociente DEEP f_0(x) no ponto de domínio x = COSET_SHIFT * omegaDomain^queryIdx.
        uint256 x = _mul(COSET_SHIFT, _pow(ctx.omegaDomain, queryIdx));
        uint256 val = _computeDeepQuotient(x, traceA, traceB, compVal, hdr, ctx);

        // 4. Verifica todas as rodadas de dobra FRI até `friFinalValue`.
        return _verifyFriRounds(proof, offset, queryIdx, x, val, hdr, ctx, friRoots, gammas);
    }

    function _verifyFriRounds(
        bytes calldata proof,
        uint256 offset,
        uint256 idx,
        uint256 x,
        uint256 val,
        StarkHeader memory hdr,
        TranscriptContext memory ctx,
        bytes32[] memory friRoots,
        uint256[] memory gammas
    ) internal pure returns (bool ok, uint256 nextOffset) {
        uint256 curSize = ctx.domainSize;
        uint256 numRounds = hdr.logTraceLen;
        for (uint256 r = 0; r < numRounds; r++) {
            uint256 depth = uint256(ctx.logDomainLen) - r;
            uint256 half = curSize >> 1;
            bool isNeg = idx >= half;
            uint256 posIdx = isNeg ? (idx - half) : idx;
            uint256 siblingIdx = isNeg ? posIdx : (posIdx + half);

            // Verifica inclusão Merkle de `val` em `idx` na camada FRI `r`.
            if (!_verifyMerklePath(
                    proof, offset, depth, idx, sha256(abi.encodePacked(uint8(0x00), uint64(val))), friRoots[r]
                )) {
                return (false, offset);
            }
            offset += depth * 32;

            // Lê e verifica inclusão Merkle de `siblingVal` em `siblingIdx` na camada FRI `r`.
            uint64 siblingVal = _readU64(proof, offset);
            offset += 8;
            if (siblingVal >= GOLDILOCKS_P) {
                return (false, offset);
            }
            if (!_verifyMerklePath(
                    proof, offset, depth, siblingIdx, sha256(abi.encodePacked(uint8(0x00), siblingVal)), friRoots[r]
                )) {
                return (false, offset);
            }
            offset += depth * 32;

            // Aplica a equação de dobra FRI: f_{r+1}(x^2) = (vPos + vNeg)/2 + gamma_r * (vPos - vNeg)/(2 * xPos).
            uint256 xPos = isNeg ? _sub(0, x) : x;
            val = _foldFriPair(isNeg ? uint256(siblingVal) : val, isNeg ? val : uint256(siblingVal), xPos, gammas[r]);

            idx = posIdx;
            x = _mul(xPos, xPos);
            curSize = half;
        }

        if (val != hdr.friFinalValue) {
            return (false, offset);
        }
        return (true, offset);
    }

    function _foldFriPair(uint256 vPos, uint256 vNeg, uint256 xPos, uint256 gamma) internal pure returns (uint256) {
        uint256 fEven = _mul(_add(vPos, vNeg), INV_2);
        uint256 fOdd = _mul(_sub(vPos, vNeg), _inv(_mul(2, xPos)));
        return _add(fEven, _mul(gamma, fOdd));
    }

    function _computeDeepQuotient(
        uint256 x,
        uint64 traceA,
        uint64 traceB,
        uint64 compVal,
        StarkHeader memory hdr,
        TranscriptContext memory ctx
    ) internal pure returns (uint256) {
        uint256 invXMinusZ = _inv(_sub(x, ctx.z));
        uint256 invXMinusWz = _inv(_sub(x, _mul(ctx.omegaTrace, ctx.z)));

        uint256 q0 = _mul(_sub(traceA, hdr.oodA), invXMinusZ);
        uint256 q1 = _mul(_sub(traceA, hdr.oodANext), invXMinusWz);
        uint256 q2 = _mul(_sub(traceB, hdr.oodB), invXMinusZ);
        uint256 q3 = _mul(_sub(traceB, hdr.oodBNext), invXMinusWz);
        uint256 q4 = _mul(_sub(compVal, hdr.oodComp), invXMinusZ);

        uint256 b1 = ctx.beta;
        uint256 b2 = _mul(b1, b1);
        uint256 b3 = _mul(b2, b1);
        uint256 b4 = _mul(b3, b1);

        return _add(q0, _add(_add(_mul(b1, q1), _mul(b2, q2)), _add(_mul(b3, q3), _mul(b4, q4))));
    }

    function _verifyMerklePath(
        bytes calldata proof,
        uint256 pathOffset,
        uint256 depth,
        uint256 idx,
        bytes32 leafHash,
        bytes32 expectedRoot
    ) internal pure returns (bool) {
        bytes32 node = leafHash;
        for (uint256 level = 0; level < depth; level++) {
            bytes32 sibling = _readBytes32(proof, pathOffset + level * 32);
            if (((idx >> level) & 1) == 0) {
                node = sha256(abi.encodePacked(uint8(0x01), node, sibling));
            } else {
                node = sha256(abi.encodePacked(uint8(0x01), sibling, node));
            }
        }
        return node == expectedRoot;
    }

    function _hashPublicInputs(bytes32[] calldata publicInputs) internal pure returns (bytes32) {
        bytes memory packed = new bytes(publicInputs.length * 32);
        for (uint256 i = 0; i < publicInputs.length; i++) {
            bytes32 word = publicInputs[i];
            assembly {
                mstore(add(add(packed, 0x20), mul(i, 32)), word)
            }
        }
        return sha256(packed);
    }

    function _squeezeField(bytes32 state, bytes memory label) internal pure returns (uint256) {
        bytes32 digest = sha256(abi.encodePacked(state, label));
        uint64 raw = uint64(uint256(digest) >> 192);
        return uint256(raw) % GOLDILOCKS_P;
    }

    function _squeezeOodZ(bytes32 state, uint256 traceLen, uint256 domainSize) internal pure returns (uint256) {
        uint256 invShift = _inv(COSET_SHIFT);
        for (uint8 c = 0; c < 255; c++) {
            bytes32 digest = sha256(abi.encodePacked(state, "ood_z", c));
            uint256 cand = uint256(uint64(uint256(digest) >> 192)) % GOLDILOCKS_P;
            if (cand == 0) continue;
            if (_pow(cand, traceLen) == 1) continue;
            if (_pow(_mul(cand, invShift), domainSize) == 1) continue;
            return cand;
        }
        revert("OOD z derivation failed");
    }

    function _squeezeQueryIndex(bytes32 state, uint32 qIdx, uint256 domainSize) internal pure returns (uint256) {
        bytes32 digest = sha256(abi.encodePacked(state, "query", qIdx));
        uint64 raw = uint64(uint256(digest) >> 192);
        return uint256(raw) % domainSize;
    }

    function _rootOfUnity(uint8 logOrder) internal pure returns (uint256) {
        uint256 w = OMEGA_32;
        uint256 squarings = 32 - uint256(logOrder);
        for (uint256 i = 0; i < squarings; i++) {
            w = mulmod(w, w, GOLDILOCKS_P);
        }
        return w;
    }

    function _add(uint256 a, uint256 b) internal pure returns (uint256) {
        return addmod(a, b, GOLDILOCKS_P);
    }

    function _sub(uint256 a, uint256 b) internal pure returns (uint256) {
        return a >= b ? (a - b) : (GOLDILOCKS_P - (b - a));
    }

    function _mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return mulmod(a, b, GOLDILOCKS_P);
    }

    function _pow(uint256 base, uint256 exp) internal pure returns (uint256 result) {
        result = 1;
        uint256 b = base % GOLDILOCKS_P;
        uint256 e = exp;
        while (e > 0) {
            if ((e & 1) == 1) {
                result = mulmod(result, b, GOLDILOCKS_P);
            }
            b = mulmod(b, b, GOLDILOCKS_P);
            e >>= 1;
        }
    }

    function _inv(uint256 a) internal pure returns (uint256) {
        return _pow(a, GOLDILOCKS_P - 2);
    }

    function _readBytes32(bytes calldata data, uint256 offset) internal pure returns (bytes32 word) {
        assembly {
            word := calldataload(add(data.offset, offset))
        }
    }

    function _readU64(bytes calldata data, uint256 offset) internal pure returns (uint64 val) {
        bytes32 word;
        assembly {
            word := calldataload(add(data.offset, offset))
        }
        val = uint64(uint256(word) >> 192);
    }
}
