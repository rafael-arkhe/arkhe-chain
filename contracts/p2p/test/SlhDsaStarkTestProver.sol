// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {SlhDsaStarkVerifier} from "../SlhDsaStarkVerifier.sol";

/**
 * @title SlhDsaStarkTestProver
 * @notice Provador PQ-STARK determinístico sobre o corpo primo Stark251 para testes Foundry do
 *         `SlhDsaStarkVerifier` (traço AIR de 3 colunas `S, W, R`, OOD, composição DEEP e
 *         dobramento FRI multi-camada com solidez >= 96 bits).
 */
library SlhDsaStarkTestProver {
    bytes32 internal constant SLH_DSA_AIR_DOMAIN = keccak256("ARKHE-SLH-DSA-128S-STARK-V1");
    uint256 internal constant STARK_P =
        0x0800000000000011000000000000000000000000000000000000000000000001;
    uint256 internal constant FIELD_GENERATOR = 3;
    uint256 internal constant INV_2 =
        0x0400000000000008800000000000000000000000000000000000000000000001;

    struct ProverCtx {
        uint256 n;
        uint256 blowup;
        uint256 d;
        uint256 numLayers;
        uint256 numQueries;
        uint256 omega;
        uint256 eta;
        uint256 lastPoint;
        uint256 initState;
        uint256 finalState;
        uint256 signedWeight;
        uint256 c1;
        uint256 c2;
        uint256 kEnv;
        uint256[7] alphas;
        uint256 z;
        uint256[6] gammas;
        bytes32 traceRoot;
        bytes32 compRoot;
        uint256 oodSZ;
        uint256 oodSGz;
        uint256 oodWZ;
        uint256 oodWGz;
        uint256 oodRZ;
        uint256 oodCompZ;
        bytes32 transcript;
    }

    struct LdeData {
        uint256[] domain;
        uint256[] ldeS;
        uint256[] ldeW;
        uint256[] ldeR;
        uint256[] ldeComp;
        bytes32[][] traceTree;
        bytes32[][] compTree;
    }

    function prove(
        bytes32[] memory publicInputs,
        uint256[] memory weightDeltas,
        uint32 traceLength,
        uint32 blowupFactor,
        uint8 numLayers,
        uint8 numQueries
    ) internal view returns (bytes memory) {
        ProverCtx memory ctx;
        ctx.n = uint256(traceLength);
        ctx.blowup = uint256(blowupFactor);
        ctx.d = ctx.n * ctx.blowup;
        ctx.numLayers = uint256(numLayers);
        ctx.numQueries = uint256(numQueries);
        ctx.omega = _modExp(FIELD_GENERATOR, (STARK_P - 1) / ctx.n);
        ctx.eta = _modExp(FIELD_GENERATOR, (STARK_P - 1) / ctx.d);
        ctx.lastPoint = _modExp(ctx.omega, ctx.n - 1);

        ctx.initState = uint256(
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
        ctx.signedWeight = uint256(publicInputs[5]) % STARK_P;
        ctx.c1 = uint256(keccak256(abi.encode(SLH_DSA_AIR_DOMAIN, "C1", publicInputs[1])))
            % STARK_P;
        ctx.c2 = uint256(keccak256(abi.encode(SLH_DSA_AIR_DOMAIN, "C2", publicInputs[3])))
            % STARK_P;
        ctx.kEnv = uint256(publicInputs[2]) % STARK_P;

        // 1. Constrói traço AIR de 3 colunas (S, W, R).
        (uint256[] memory colS, uint256[] memory colW, uint256[] memory colR) =
            _buildTrace(ctx, weightDeltas);
        ctx.finalState = colS[ctx.n - 1];

        // 2. Interpola polinômios de traço e avalia no coset LDE.
        uint256[] memory polyS = _interpolate(colS, ctx.omega);
        uint256[] memory polyW = _interpolate(colW, ctx.omega);
        uint256[] memory polyR = _interpolate(colR, ctx.omega);

        LdeData memory lde = _commitTraceLde(ctx, polyS, polyW, polyR);
        ctx.traceRoot = lde.traceTree[lde.traceTree.length - 1][0];

        // 3. Fiat-Shamir -> alphas.
        ctx.transcript = keccak256(
            abi.encode(
                SLH_DSA_AIR_DOMAIN,
                publicInputs[0],
                publicInputs[1],
                publicInputs[2],
                publicInputs[3],
                publicInputs[4],
                ctx.signedWeight,
                uint256(publicInputs[6]),
                ctx.finalState,
                traceLength,
                blowupFactor,
                ctx.traceRoot
            )
        );
        for (uint256 i = 0; i < 7; i++) {
            ctx.alphas[i] = uint256(keccak256(abi.encode(ctx.transcript, i))) % STARK_P;
        }

        // 4. Polinômio de composição H(x) no domínio LDE.
        _commitCompLde(ctx, lde);
        ctx.compRoot = lde.compTree[lde.compTree.length - 1][0];

        // 5. Desafio OOD z e avaliações OOD.
        ctx.transcript = keccak256(abi.encode(ctx.transcript, ctx.compRoot));
        ctx.z = uint256(keccak256(abi.encode(ctx.transcript, bytes32("OOD_Z")))) % STARK_P;
        uint256 wz = mulmod(ctx.omega, ctx.z, STARK_P);
        ctx.oodSZ = _evalPoly(polyS, ctx.z);
        ctx.oodSGz = _evalPoly(polyS, wz);
        ctx.oodWZ = _evalPoly(polyW, ctx.z);
        ctx.oodWGz = _evalPoly(polyW, wz);
        ctx.oodRZ = _evalPoly(polyR, ctx.z);
        ctx.oodCompZ = _evalCompPoint(
            ctx, ctx.z, ctx.oodSZ, ctx.oodSGz, ctx.oodWZ, ctx.oodWGz, ctx.oodRZ
        );

        // 6. Coeficientes DEEP e camada 0 FRI.
        ctx.transcript = keccak256(
            abi.encode(
                ctx.transcript,
                ctx.oodSZ,
                ctx.oodSGz,
                ctx.oodWZ,
                ctx.oodWGz,
                ctx.oodRZ,
                ctx.oodCompZ
            )
        );
        for (uint256 i = 0; i < 6; i++) {
            ctx.gammas[i] =
                uint256(keccak256(abi.encode(ctx.transcript, uint256(10) + i))) % STARK_P;
        }

        uint256[] memory curEvals = _computeDeepLayer0(ctx, lde);

        // 7. Rodadas FRI e aberturas de consultas.
        (bytes32[] memory friRoots, uint256[] memory finalPoly, SlhDsaStarkVerifier.QueryOpening[] memory queries) =
            _runFriAndQueries(ctx, lde, curEvals);

        SlhDsaStarkVerifier.SlhDsaStarkProof memory proof = SlhDsaStarkVerifier.SlhDsaStarkProof({
            programVKey: publicInputs[0],
            finalState: ctx.finalState,
            traceRoot: ctx.traceRoot,
            compRoot: ctx.compRoot,
            oodSZ: ctx.oodSZ,
            oodSGz: ctx.oodSGz,
            oodWZ: ctx.oodWZ,
            oodWGz: ctx.oodWGz,
            oodRZ: ctx.oodRZ,
            oodCompZ: ctx.oodCompZ,
            friRoots: friRoots,
            finalPoly: finalPoly,
            queries: queries
        });
        return abi.encode(proof);
    }

    function _runFriAndQueries(
        ProverCtx memory ctx,
        LdeData memory lde,
        uint256[] memory curEvals
    )
        internal
        view
        returns (
            bytes32[] memory friRoots,
            uint256[] memory finalPoly,
            SlhDsaStarkVerifier.QueryOpening[] memory queries
        )
    {
        friRoots = new bytes32[](ctx.numLayers);
        uint256[][] memory friEvals = new uint256[][](ctx.numLayers);
        bytes32[][][] memory friTrees = new bytes32[][][](ctx.numLayers);
        uint256[] memory curDomain = lde.domain;

        for (uint256 l = 0; l < ctx.numLayers; l++) {
            uint256 half = curEvals.length >> 1;
            bytes32[] memory pairLeaves = new bytes32[](half);
            for (uint256 i = 0; i < half; i++) {
                pairLeaves[i] = keccak256(abi.encodePacked(curEvals[i], curEvals[i + half]));
            }
            bytes32[][] memory tree = _buildMerkleTree(pairLeaves);
            bytes32 root = tree[tree.length - 1][0];
            friRoots[l] = root;
            friEvals[l] = curEvals;
            friTrees[l] = tree;

            ctx.transcript = keccak256(abi.encode(ctx.transcript, root));
            uint256 beta =
                uint256(keccak256(abi.encode(ctx.transcript, bytes32("FRI_BETA"), l))) % STARK_P;

            (curEvals, curDomain) = _foldFriLayer(curEvals, curDomain, beta);
        }

        finalPoly = new uint256[](1);
        finalPoly[0] = curEvals[0];
        ctx.transcript =
            keccak256(abi.encode(ctx.transcript, keccak256(abi.encodePacked(finalPoly))));

        queries = new SlhDsaStarkVerifier.QueryOpening[](ctx.numQueries);
        for (uint256 q = 0; q < ctx.numQueries; q++) {
            uint256 idx =
                uint256(keccak256(abi.encode(ctx.transcript, bytes32("QUERY"), q))) % ctx.d;
            queries[q] = _buildQueryOpening(ctx, lde, friEvals, friTrees, idx);
        }
    }

    function _foldFriLayer(uint256[] memory curEvals, uint256[] memory curDomain, uint256 beta)
        internal
        view
        returns (uint256[] memory nextEvals, uint256[] memory nextDomain)
    {
        uint256 half = curEvals.length >> 1;
        nextEvals = new uint256[](half);
        nextDomain = new uint256[](half);
        for (uint256 i = 0; i < half; i++) {
            uint256 fPos = curEvals[i];
            uint256 fNeg = curEvals[i + half];
            uint256 evenPart = mulmod(addmod(fPos, fNeg, STARK_P), INV_2, STARK_P);
            uint256 oddPart = mulmod(
                mulmod(_sub(fPos, fNeg), INV_2, STARK_P), _modInv(curDomain[i]), STARK_P
            );
            nextEvals[i] = addmod(evenPart, mulmod(beta, oddPart, STARK_P), STARK_P);
            nextDomain[i] = mulmod(curDomain[i], curDomain[i], STARK_P);
        }
    }

    function _buildTrace(ProverCtx memory ctx, uint256[] memory weightDeltas)
        internal
        pure
        returns (uint256[] memory colS, uint256[] memory colW, uint256[] memory colR)
    {
        colS = new uint256[](ctx.n);
        colW = new uint256[](ctx.n);
        colR = new uint256[](ctx.n);
        colS[0] = ctx.initState;
        colW[0] = 0;
        for (uint256 i = 0; i < ctx.n - 1; i++) {
            uint256 delta = i < weightDeltas.length ? (weightDeltas[i] % STARK_P) : 0;
            colR[i] = delta;
            uint256 s = colS[i];
            uint256 s3 = mulmod(mulmod(s, s, STARK_P), s, STARK_P);
            uint256 c1SW = mulmod(ctx.c1, mulmod(s, colW[i], STARK_P), STARK_P);
            uint256 c2R = mulmod(ctx.c2, delta, STARK_P);
            colS[i + 1] = addmod(addmod(s3, c1SW, STARK_P), addmod(c2R, ctx.kEnv, STARK_P), STARK_P);
            colW[i + 1] = addmod(colW[i], delta, STARK_P);
        }
        colR[ctx.n - 1] = 0;
    }

    function _commitTraceLde(
        ProverCtx memory ctx,
        uint256[] memory polyS,
        uint256[] memory polyW,
        uint256[] memory polyR
    ) internal pure returns (LdeData memory lde) {
        lde.domain = new uint256[](ctx.d);
        lde.ldeS = new uint256[](ctx.d);
        lde.ldeW = new uint256[](ctx.d);
        lde.ldeR = new uint256[](ctx.d);
        bytes32[] memory leaves = new bytes32[](ctx.d);

        uint256 curX = FIELD_GENERATOR;
        for (uint256 i = 0; i < ctx.d; i++) {
            lde.domain[i] = curX;
            uint256 sv = _evalPoly(polyS, curX);
            uint256 wv = _evalPoly(polyW, curX);
            uint256 rv = _evalPoly(polyR, curX);
            lde.ldeS[i] = sv;
            lde.ldeW[i] = wv;
            lde.ldeR[i] = rv;
            leaves[i] = keccak256(abi.encodePacked(sv, wv, rv));
            curX = mulmod(curX, ctx.eta, STARK_P);
        }
        lde.traceTree = _buildMerkleTree(leaves);
    }

    function _commitCompLde(ProverCtx memory ctx, LdeData memory lde) internal view {
        lde.ldeComp = new uint256[](ctx.d);
        bytes32[] memory leaves = new bytes32[](ctx.d);
        for (uint256 i = 0; i < ctx.d; i++) {
            uint256 nextI = (i + ctx.blowup) % ctx.d;
            uint256 cv = _evalCompPoint(
                ctx,
                lde.domain[i],
                lde.ldeS[i],
                lde.ldeS[nextI],
                lde.ldeW[i],
                lde.ldeW[nextI],
                lde.ldeR[i]
            );
            lde.ldeComp[i] = cv;
            leaves[i] = keccak256(abi.encodePacked(cv));
        }
        lde.compTree = _buildMerkleTree(leaves);
    }

    function _evalCompPoint(
        ProverCtx memory ctx,
        uint256 x,
        uint256 sx,
        uint256 sgx,
        uint256 wx,
        uint256 wgx,
        uint256 rx
    ) internal view returns (uint256 acc) {
        uint256 invXMinus1 = _modInv(_sub(x, 1));
        uint256 xMinusLast = _sub(x, ctx.lastPoint);
        uint256 invXMinusLast = _modInv(xMinusLast);
        uint256 invXPowNMinus1 = _modInv(_sub(_modExp(x, ctx.n), 1));

        acc = mulmod(ctx.alphas[0], mulmod(_sub(sx, ctx.initState), invXMinus1, STARK_P), STARK_P);
        acc = addmod(
            acc,
            mulmod(ctx.alphas[1], mulmod(_sub(sx, ctx.finalState), invXMinusLast, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ctx.alphas[2], mulmod(wx, invXMinus1, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ctx.alphas[3], mulmod(_sub(wx, ctx.signedWeight), invXMinusLast, STARK_P), STARK_P),
            STARK_P
        );
        acc = addmod(
            acc,
            mulmod(ctx.alphas[4], mulmod(rx, invXMinusLast, STARK_P), STARK_P),
            STARK_P
        );

        uint256 s3 = mulmod(mulmod(sx, sx, STARK_P), sx, STARK_P);
        uint256 c1SW = mulmod(ctx.c1, mulmod(sx, wx, STARK_P), STARK_P);
        uint256 c2R = mulmod(ctx.c2, rx, STARK_P);
        uint256 expectedNextS =
            addmod(addmod(s3, c1SW, STARK_P), addmod(c2R, ctx.kEnv, STARK_P), STARK_P);
        uint256 transS = _sub(sgx, expectedNextS);
        uint256 transW = _sub(wgx, addmod(wx, rx, STARK_P));

        uint256 qFactor = mulmod(xMinusLast, invXPowNMinus1, STARK_P);
        acc = addmod(acc, mulmod(ctx.alphas[5], mulmod(transS, qFactor, STARK_P), STARK_P), STARK_P);
        acc = addmod(acc, mulmod(ctx.alphas[6], mulmod(transW, qFactor, STARK_P), STARK_P), STARK_P);
    }

    function _computeDeepLayer0(ProverCtx memory ctx, LdeData memory lde)
        internal
        view
        returns (uint256[] memory evals)
    {
        evals = new uint256[](ctx.d);
        uint256 wz = mulmod(ctx.omega, ctx.z, STARK_P);
        for (uint256 i = 0; i < ctx.d; i++) {
            uint256 x = lde.domain[i];
            uint256 invXZ = _modInv(_sub(x, ctx.z));
            uint256 invXWz = _modInv(_sub(x, wz));

            uint256 acc = mulmod(
                ctx.gammas[0], mulmod(_sub(lde.ldeS[i], ctx.oodSZ), invXZ, STARK_P), STARK_P
            );
            acc = addmod(
                acc,
                mulmod(ctx.gammas[1], mulmod(_sub(lde.ldeS[i], ctx.oodSGz), invXWz, STARK_P), STARK_P),
                STARK_P
            );
            acc = addmod(
                acc,
                mulmod(ctx.gammas[2], mulmod(_sub(lde.ldeW[i], ctx.oodWZ), invXZ, STARK_P), STARK_P),
                STARK_P
            );
            acc = addmod(
                acc,
                mulmod(ctx.gammas[3], mulmod(_sub(lde.ldeW[i], ctx.oodWGz), invXWz, STARK_P), STARK_P),
                STARK_P
            );
            acc = addmod(
                acc,
                mulmod(ctx.gammas[4], mulmod(_sub(lde.ldeR[i], ctx.oodRZ), invXZ, STARK_P), STARK_P),
                STARK_P
            );
            acc = addmod(
                acc,
                mulmod(ctx.gammas[5], mulmod(_sub(lde.ldeComp[i], ctx.oodCompZ), invXZ, STARK_P), STARK_P),
                STARK_P
            );
            evals[i] = acc;
        }
    }

    function _buildQueryOpening(
        ProverCtx memory ctx,
        LdeData memory lde,
        uint256[][] memory friEvals,
        bytes32[][][] memory friTrees,
        uint256 idx
    ) internal pure returns (SlhDsaStarkVerifier.QueryOpening memory opening) {
        opening.sVal = lde.ldeS[idx];
        opening.wVal = lde.ldeW[idx];
        opening.rVal = lde.ldeR[idx];
        opening.traceBranch = _openMerkle(lde.traceTree, idx);
        opening.compVal = lde.ldeComp[idx];
        opening.compBranch = _openMerkle(lde.compTree, idx);
        opening.friSiblingVals = new uint256[](ctx.numLayers);
        opening.friBranches = new bytes32[][](ctx.numLayers);

        uint256 curIdx = idx;
        uint256 curSize = ctx.d;
        for (uint256 l = 0; l < ctx.numLayers; l++) {
            uint256 half = curSize >> 1;
            uint256 pairIdx = curIdx % half;
            uint256 siblingIdx = curIdx < half ? (pairIdx + half) : pairIdx;
            opening.friSiblingVals[l] = friEvals[l][siblingIdx];
            opening.friBranches[l] = _openMerkle(friTrees[l], pairIdx);
            curIdx = pairIdx;
            curSize = half;
        }
    }

    function _interpolate(uint256[] memory values, uint256 omega)
        internal
        view
        returns (uint256[] memory coeffs)
    {
        uint256 n = values.length;
        coeffs = new uint256[](n);
        uint256 invN = _modInv(n);
        uint256 invOmega = _modInv(omega);

        for (uint256 j = 0; j < n; j++) {
            uint256 acc = 0;
            uint256 w = _modExp(invOmega, j);
            uint256 cur = 1;
            for (uint256 k = 0; k < n; k++) {
                acc = addmod(acc, mulmod(values[k], cur, STARK_P), STARK_P);
                cur = mulmod(cur, w, STARK_P);
            }
            coeffs[j] = mulmod(acc, invN, STARK_P);
        }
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

    function _buildMerkleTree(bytes32[] memory leaves)
        internal
        pure
        returns (bytes32[][] memory tree)
    {
        uint256 depth = _log2(leaves.length);
        tree = new bytes32[][](depth + 1);
        tree[0] = leaves;
        bytes32[] memory current = leaves;
        for (uint256 level = 0; level < depth; level++) {
            uint256 nextLen = current.length >> 1;
            bytes32[] memory next = new bytes32[](nextLen);
            for (uint256 i = 0; i < nextLen; i++) {
                next[i] = keccak256(abi.encodePacked(current[2 * i], current[2 * i + 1]));
            }
            tree[level + 1] = next;
            current = next;
        }
    }

    function _openMerkle(bytes32[][] memory tree, uint256 index)
        internal
        pure
        returns (bytes32[] memory branch)
    {
        uint256 depth = tree.length - 1;
        branch = new bytes32[](depth);
        uint256 idx = index;
        for (uint256 level = 0; level < depth; level++) {
            branch[level] = tree[level][idx ^ 1];
            idx >>= 1;
        }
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

    function _log2(uint256 x) internal pure returns (uint256 r) {
        while (x > 1) {
            x >>= 1;
            unchecked {
                ++r;
            }
        }
    }
}
