// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PqStarkTestProver
/// @notice Provador STARK + FRI determinístico em Solidity para testes Foundry sobre o corpo
///         Goldilocks (`p = 2^64 - 2^32 + 1`), gerando provas canônicas `ARKHE-PQ-STARK-FRI-V1`
///         byte-a-byte idênticas ao provador Rust de `proof-scheme-router`.
library PqStarkTestProver {
    bytes internal constant PQ_STARK_DOMAIN = "ARKHE-PQ-STARK-FRI-V1";
    uint256 internal constant P = 18446744069414584321;
    uint256 internal constant OMEGA_32 = 1753635133440165772;
    uint256 internal constant COSET_SHIFT = 7;
    uint256 internal constant INV_2 = 9223372034707292161;
    uint8 internal constant VERSION = 1;

    struct ProverState {
        bytes32 imageId;
        uint8 logTraceLen;
        uint8 logBlowup;
        uint8 numQueries;
        uint8 logDomainLen;
        uint256 n;
        uint256 d;
        uint256 omegaTrace;
        uint256 omegaDomain;
        uint256 initA;
        uint256 initB;
        uint256 finalA;
        uint256 finalB;
        uint256 alpha;
        uint256 z;
        uint256 beta;
        uint256 oodA;
        uint256 oodANext;
        uint256 oodB;
        uint256 oodBNext;
        uint256 oodComp;
        uint256 friFinalValue;
        bytes32 traceRoot;
        bytes32 compRoot;
        bytes32 state;
    }

    function prove(
        bytes32 imageId,
        bytes32[] memory publicInputs,
        uint8 logTraceLen,
        uint8 logBlowup,
        uint8 numQueries
    ) internal pure returns (bytes memory) {
        ProverState memory ps;
        ps.imageId = imageId;
        ps.logTraceLen = logTraceLen;
        ps.logBlowup = logBlowup;
        ps.numQueries = numQueries;
        ps.logDomainLen = logTraceLen + logBlowup;
        ps.n = uint256(1) << logTraceLen;
        ps.d = uint256(1) << ps.logDomainLen;
        ps.omegaTrace = _rootOfUnity(logTraceLen);
        ps.omegaDomain = _rootOfUnity(ps.logDomainLen);
        ps.initA = uint256(publicInputs[0]) % P;
        ps.initB = uint256(publicInputs[publicInputs.length > 1 ? 1 : 0]) % P;

        // 1. Traço AIR grau 2: a_{i+1} = b_i, b_{i+1} = a_i^2 + b_i + 1.
        uint256[] memory colA = new uint256[](ps.n);
        uint256[] memory colB = new uint256[](ps.n);
        colA[0] = ps.initA;
        colB[0] = ps.initB;
        for (uint256 i = 0; i < ps.n - 1; i++) {
            colA[i + 1] = colB[i];
            colB[i + 1] = _add(_add(_mul(colA[i], colA[i]), colB[i]), 1);
        }
        ps.finalA = colA[ps.n - 1];
        ps.finalB = colB[ps.n - 1];

        // 2. Interpola polinômios e avalia no coset LDE.
        uint256[] memory polyA = _interpolate(colA, ps.omegaTrace);
        uint256[] memory polyB = _interpolate(colB, ps.omegaTrace);

        uint256[] memory domain = new uint256[](ps.d);
        uint256[] memory ldeA = new uint256[](ps.d);
        uint256[] memory ldeB = new uint256[](ps.d);
        bytes32[] memory traceLeaves = new bytes32[](ps.d);
        uint256 curX = COSET_SHIFT;
        for (uint256 i = 0; i < ps.d; i++) {
            domain[i] = curX;
            ldeA[i] = _evalPoly(polyA, curX);
            ldeB[i] = _evalPoly(polyB, curX);
            traceLeaves[i] = sha256(abi.encodePacked(uint8(0x00), uint64(ldeA[i]), uint64(ldeB[i])));
            curX = _mul(curX, ps.omegaDomain);
        }
        bytes32[][] memory traceTree = _buildMerkleTree(traceLeaves);
        ps.traceRoot = traceTree[traceTree.length - 1][0];

        // 3. Fiat-Shamir -> alpha.
        ps.state = sha256(
            abi.encodePacked(
                PQ_STARK_DOMAIN,
                ps.imageId,
                _hashPublicInputs(publicInputs),
                ps.logTraceLen,
                ps.logBlowup,
                ps.numQueries,
                uint64(ps.finalA),
                uint64(ps.finalB),
                ps.traceRoot
            )
        );
        ps.alpha = _squeezeField(ps.state, "alpha");

        // 4. Composição C(x) no domínio LDE.
        uint256[] memory ldeComp = new uint256[](ps.d);
        bytes32[] memory compLeaves = new bytes32[](ps.d);
        uint256 blowup = uint256(1) << ps.logBlowup;
        for (uint256 i = 0; i < ps.d; i++) {
            uint256 nextI = (i + blowup) % ps.d;
            ldeComp[i] = _evalComp(ps, domain[i], ldeA[i], ldeA[nextI], ldeB[i], ldeB[nextI]);
            compLeaves[i] = sha256(abi.encodePacked(uint8(0x00), uint64(ldeComp[i])));
        }
        bytes32[][] memory compTree = _buildMerkleTree(compLeaves);
        ps.compRoot = compTree[compTree.length - 1][0];

        // 5. OOD z e avaliações.
        ps.state = sha256(abi.encodePacked(ps.state, "comp", ps.compRoot));
        ps.z = _squeezeOodZ(ps.state, ps.n, ps.d);
        uint256 wz = _mul(ps.omegaTrace, ps.z);
        ps.oodA = _evalPoly(polyA, ps.z);
        ps.oodANext = _evalPoly(polyA, wz);
        ps.oodB = _evalPoly(polyB, ps.z);
        ps.oodBNext = _evalPoly(polyB, wz);
        ps.oodComp = _evalComp(ps, ps.z, ps.oodA, ps.oodANext, ps.oodB, ps.oodBNext);

        // 6. Quociente DEEP f_0(x).
        ps.state = sha256(
            abi.encodePacked(
                ps.state,
                "ood",
                uint64(ps.oodA),
                uint64(ps.oodANext),
                uint64(ps.oodB),
                uint64(ps.oodBNext),
                uint64(ps.oodComp)
            )
        );
        ps.beta = _squeezeField(ps.state, "beta");

        uint256[] memory curEvals = _computeDeepLayer0(ps, domain, ldeA, ldeB, ldeComp);

        // 7. Rodadas FRI.
        uint256 numRounds = ps.logTraceLen;
        uint256[][] memory friEvals = new uint256[][](numRounds);
        bytes32[][][] memory friTrees = new bytes32[][][](numRounds);
        uint256[] memory curDomain = domain;

        for (uint256 r = 0; r < numRounds; r++) {
            bytes32[] memory leaves = new bytes32[](curEvals.length);
            for (uint256 i = 0; i < curEvals.length; i++) {
                leaves[i] = sha256(abi.encodePacked(uint8(0x00), uint64(curEvals[i])));
            }
            bytes32[][] memory tree = _buildMerkleTree(leaves);
            bytes32 root = tree[tree.length - 1][0];
            friEvals[r] = curEvals;
            friTrees[r] = tree;

            ps.state = sha256(abi.encodePacked(ps.state, "fri_layer", uint8(r), root));
            uint256 gamma = _squeezeField(ps.state, "gamma");

            uint256 half = curEvals.length >> 1;
            uint256[] memory nextEvals = new uint256[](half);
            uint256[] memory nextDomain = new uint256[](half);
            for (uint256 i = 0; i < half; i++) {
                uint256 xPos = curDomain[i];
                uint256 vPos = curEvals[i];
                uint256 vNeg = curEvals[i + half];
                uint256 fEven = _mul(_add(vPos, vNeg), INV_2);
                uint256 fOdd = _mul(_sub(vPos, vNeg), _inv(_mul(2, xPos)));
                nextEvals[i] = _add(fEven, _mul(gamma, fOdd));
                nextDomain[i] = _mul(xPos, xPos);
            }
            curEvals = nextEvals;
            curDomain = nextDomain;
        }

        ps.friFinalValue = curEvals[0];
        ps.state = sha256(abi.encodePacked(ps.state, "fri_final", uint64(ps.friFinalValue)));

        // 8. Serializa prova canônica.
        return _serializeProof(ps, ldeA, ldeB, ldeComp, traceTree, compTree, friEvals, friTrees);
    }

    function _serializeProof(
        ProverState memory ps,
        uint256[] memory ldeA,
        uint256[] memory ldeB,
        uint256[] memory ldeComp,
        bytes32[][] memory traceTree,
        bytes32[][] memory compTree,
        uint256[][] memory friEvals,
        bytes32[][][] memory friTrees
    ) internal pure returns (bytes memory out) {
        out = abi.encodePacked(
            ps.imageId,
            ps.logTraceLen,
            ps.logBlowup,
            ps.numQueries,
            VERSION,
            uint64(ps.finalA),
            uint64(ps.finalB),
            ps.traceRoot,
            ps.compRoot,
            uint64(ps.oodA),
            uint64(ps.oodANext),
            uint64(ps.oodB),
            uint64(ps.oodBNext),
            uint64(ps.oodComp),
            uint64(ps.friFinalValue)
        );

        uint256 numRounds = ps.logTraceLen;
        for (uint256 r = 0; r < numRounds; r++) {
            bytes32[][] memory t = friTrees[r];
            out = abi.encodePacked(out, t[t.length - 1][0]);
        }

        for (uint256 q = 0; q < ps.numQueries; q++) {
            uint256 qIdx = _squeezeQueryIndex(ps.state, uint32(q), ps.d);
            out = abi.encodePacked(out, uint64(ldeA[qIdx]), uint64(ldeB[qIdx]), _openMerkle(traceTree, qIdx));
            out = abi.encodePacked(out, uint64(ldeComp[qIdx]), _openMerkle(compTree, qIdx));
            out = abi.encodePacked(out, _serializeFriQuery(qIdx, ps.d, numRounds, friEvals, friTrees));
        }
    }

    function _serializeFriQuery(
        uint256 qIdx,
        uint256 domainSize,
        uint256 numRounds,
        uint256[][] memory friEvals,
        bytes32[][][] memory friTrees
    ) internal pure returns (bytes memory out) {
        uint256 idx = qIdx;
        uint256 curSize = domainSize;
        for (uint256 r = 0; r < numRounds; r++) {
            uint256 half = curSize >> 1;
            bool isNeg = idx >= half;
            uint256 posIdx = isNeg ? (idx - half) : idx;
            uint256 siblingIdx = isNeg ? posIdx : (posIdx + half);

            out = abi.encodePacked(
                out,
                _openMerkle(friTrees[r], idx),
                uint64(friEvals[r][siblingIdx]),
                _openMerkle(friTrees[r], siblingIdx)
            );

            idx = posIdx;
            curSize = half;
        }
    }

    function _computeDeepLayer0(
        ProverState memory ps,
        uint256[] memory domain,
        uint256[] memory ldeA,
        uint256[] memory ldeB,
        uint256[] memory ldeComp
    ) internal pure returns (uint256[] memory evals) {
        evals = new uint256[](ps.d);
        uint256 wz = _mul(ps.omegaTrace, ps.z);
        uint256 b1 = ps.beta;
        uint256 b2 = _mul(b1, b1);
        uint256 b3 = _mul(b2, b1);
        uint256 b4 = _mul(b3, b1);
        for (uint256 i = 0; i < ps.d; i++) {
            uint256 x = domain[i];
            uint256 invXZ = _inv(_sub(x, ps.z));
            uint256 invXWZ = _inv(_sub(x, wz));
            uint256 q0 = _mul(_sub(ldeA[i], ps.oodA), invXZ);
            uint256 q1 = _mul(_sub(ldeA[i], ps.oodANext), invXWZ);
            uint256 q2 = _mul(_sub(ldeB[i], ps.oodB), invXZ);
            uint256 q3 = _mul(_sub(ldeB[i], ps.oodBNext), invXWZ);
            uint256 q4 = _mul(_sub(ldeComp[i], ps.oodComp), invXZ);
            evals[i] = _add(q0, _add(_add(_mul(b1, q1), _mul(b2, q2)), _add(_mul(b3, q3), _mul(b4, q4))));
        }
    }

    function _evalComp(ProverState memory ps, uint256 x, uint256 va, uint256 vaNext, uint256 vb, uint256 vbNext)
        internal
        pure
        returns (uint256)
    {
        uint256 omegaLast = _pow(ps.omegaTrace, ps.n - 1);
        uint256 t0 = _sub(vaNext, vb);
        uint256 t1 = _sub(vbNext, _add(_add(_mul(va, va), vb), 1));
        uint256 zTrans = _mul(_sub(_pow(x, ps.n), 1), _inv(_sub(x, omegaLast)));
        uint256 transQ = _mul(_add(t0, _mul(ps.alpha, t1)), _inv(zTrans));

        uint256 invX1 = _inv(_sub(x, 1));
        uint256 invXLast = _inv(_sub(x, omegaLast));
        uint256 b0 = _mul(_sub(va, ps.initA), invX1);
        uint256 b1 = _mul(_sub(vb, ps.initB), invX1);
        uint256 b2 = _mul(_sub(va, ps.finalA), invXLast);
        uint256 b3 = _mul(_sub(vb, ps.finalB), invXLast);

        uint256 a2 = _mul(ps.alpha, ps.alpha);
        uint256 a3 = _mul(a2, ps.alpha);
        uint256 a4 = _mul(a3, ps.alpha);
        uint256 a5 = _mul(a4, ps.alpha);

        return _add(transQ, _add(_add(_mul(a2, b0), _mul(a3, b1)), _add(_mul(a4, b2), _mul(a5, b3))));
    }

    function _interpolate(uint256[] memory evals, uint256 omega) internal pure returns (uint256[] memory coeffs) {
        uint256 n = evals.length;
        uint256 invN = _inv(n);
        uint256 invOmega = _inv(omega);
        coeffs = new uint256[](n);
        for (uint256 j = 0; j < n; j++) {
            uint256 acc = 0;
            uint256 base = _pow(invOmega, j);
            uint256 wPow = 1;
            for (uint256 i = 0; i < n; i++) {
                acc = _add(acc, _mul(evals[i], wPow));
                wPow = _mul(wPow, base);
            }
            coeffs[j] = _mul(acc, invN);
        }
    }

    function _evalPoly(uint256[] memory coeffs, uint256 x) internal pure returns (uint256 acc) {
        for (uint256 i = coeffs.length; i > 0; i--) {
            acc = _add(_mul(acc, x), coeffs[i - 1]);
        }
    }

    function _buildMerkleTree(bytes32[] memory leaves) internal pure returns (bytes32[][] memory layers) {
        uint256 depth = 0;
        uint256 sz = leaves.length;
        while (sz > 1) {
            sz >>= 1;
            depth++;
        }
        layers = new bytes32[][](depth + 1);
        layers[0] = leaves;
        for (uint256 l = 0; l < depth; l++) {
            bytes32[] memory cur = layers[l];
            bytes32[] memory next = new bytes32[](cur.length >> 1);
            for (uint256 i = 0; i < next.length; i++) {
                next[i] = sha256(abi.encodePacked(uint8(0x01), cur[2 * i], cur[2 * i + 1]));
            }
            layers[l + 1] = next;
        }
    }

    function _openMerkle(bytes32[][] memory layers, uint256 idx) internal pure returns (bytes memory path) {
        uint256 depth = layers.length - 1;
        path = new bytes(depth * 32);
        for (uint256 l = 0; l < depth; l++) {
            bytes32 sib = layers[l][idx ^ 1];
            assembly {
                mstore(add(add(path, 0x20), mul(l, 32)), sib)
            }
            idx >>= 1;
        }
    }

    function _hashPublicInputs(bytes32[] memory publicInputs) internal pure returns (bytes32) {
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
        return uint256(uint64(uint256(digest) >> 192)) % P;
    }

    function _squeezeOodZ(bytes32 state, uint256 traceLen, uint256 domainSize) internal pure returns (uint256) {
        uint256 invShift = _inv(COSET_SHIFT);
        for (uint8 c = 0; c < 255; c++) {
            bytes32 digest = sha256(abi.encodePacked(state, "ood_z", c));
            uint256 cand = uint256(uint64(uint256(digest) >> 192)) % P;
            if (cand == 0) continue;
            if (_pow(cand, traceLen) == 1) continue;
            if (_pow(_mul(cand, invShift), domainSize) == 1) continue;
            return cand;
        }
        revert("OOD z failed");
    }

    function _squeezeQueryIndex(bytes32 state, uint32 qIdx, uint256 domainSize) internal pure returns (uint256) {
        bytes32 digest = sha256(abi.encodePacked(state, "query", qIdx));
        return uint256(uint64(uint256(digest) >> 192)) % domainSize;
    }

    function _rootOfUnity(uint8 logOrder) internal pure returns (uint256) {
        uint256 w = OMEGA_32;
        uint256 squarings = 32 - uint256(logOrder);
        for (uint256 i = 0; i < squarings; i++) {
            w = mulmod(w, w, P);
        }
        return w;
    }

    function _add(uint256 a, uint256 b) internal pure returns (uint256) {
        return addmod(a, b, P);
    }

    function _sub(uint256 a, uint256 b) internal pure returns (uint256) {
        return a >= b ? (a - b) : (P - (b - a));
    }

    function _mul(uint256 a, uint256 b) internal pure returns (uint256) {
        return mulmod(a, b, P);
    }

    function _pow(uint256 base, uint256 exp) internal pure returns (uint256 result) {
        result = 1;
        uint256 b = base % P;
        uint256 e = exp;
        while (e > 0) {
            if ((e & 1) == 1) result = mulmod(result, b, P);
            b = mulmod(b, b, P);
            e >>= 1;
        }
    }

    function _inv(uint256 a) internal pure returns (uint256) {
        return _pow(a, P - 2);
    }
}
