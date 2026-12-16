// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IL2NormVerifier} from "../src/MetacognitiveGate.sol";

/// @title MockL2NormVerifier
/// @notice Doble determinístico exclusivo de testes Foundry (`contracts/agievm/test/`) com paridade
///         bit-a-bit ao coprocessador Arbitrum Stylus `stylus-metacognitive-gate::verify_l2_delta`:
///         vetores `i64` big-endian empacotados (8 bytes por peso) e compromissos `CompactHash32`
///         (SHA-512 truncado aos primeiros 32 bytes com domínio `"arkhe:fp-weights:v1"`).
contract MockL2NormVerifier is IL2NormVerifier {
    bytes internal constant WEIGHTS_HASH_DOMAIN = "arkhe:fp-weights:v1";

    function packVector(int64[] memory values) public pure returns (bytes memory out) {
        out = new bytes(values.length * 8);
        for (uint256 i = 0; i < values.length; i++) {
            // forge-lint: disable-next-line(unsafe-typecast)
            bytes8 word = bytes8(uint64(values[i]));
            uint256 offset = i * 8;
            for (uint256 b = 0; b < 8; b++) {
                out[offset + b] = word[b];
            }
        }
    }

    function packScalar(int64 value) public pure returns (bytes memory) {
        int64[] memory arr = new int64[](1);
        arr[0] = value;
        return packVector(arr);
    }

    /// @notice Calcula o compromisso `CompactHash32` idêntico a `compute_weights_hash_fp_packed` em Rust.
    function computeWeightsHash(bytes memory raw) public pure returns (bytes32) {
        if (raw.length == 0 || raw.length % 8 != 0) {
            return bytes32(0);
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 count = uint64(raw.length / 8);
        return compactHash32(abi.encodePacked(WEIGHTS_HASH_DOMAIN, count, raw));
    }

    function verifyL2Delta(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        bytes calldata weightsBeforePacked,
        bytes calldata weightsAfterPacked
    ) external pure override returns (bool valid, uint256 recomputedDeltaNormFp) {
        uint256 len = weightsBeforePacked.length;
        if (
            len == 0 || weightsAfterPacked.length == 0 || len % 8 != 0 || weightsAfterPacked.length % 8 != 0
                || len != weightsAfterPacked.length || modelHashBefore == bytes32(0) || modelHashAfter == bytes32(0)
        ) {
            return (false, 0);
        }

        if (
            computeWeightsHash(weightsBeforePacked) != modelHashBefore
                || computeWeightsHash(weightsAfterPacked) != modelHashAfter
        ) {
            return (false, 0);
        }

        uint256 count = len / 8;
        uint256 sumSq = 0;
        for (uint256 i = 0; i < count; i++) {
            int256 bVal = int256(_readI64Be(weightsBeforePacked, i * 8));
            int256 aVal = int256(_readI64Be(weightsAfterPacked, i * 8));
            int256 diff = aVal - bVal;
            uint256 absDiff = diff >= 0 ? uint256(diff) : uint256(-diff);
            uint256 sq = absDiff * absDiff;
            if (sq > type(uint128).max || sumSq > uint256(type(uint128).max) - sq) {
                return (false, 0);
            }
            sumSq += sq;
        }

        uint256 root = _sqrt(sumSq);
        if (root > type(uint64).max) {
            return (false, 0);
        }
        return (true, root);
    }

    /// @notice Calcula os primeiros 32 bytes de SHA-512 (FIPS 180-4), idêntico a `CompactHash32` em Rust.
    function compactHash32(bytes memory data) public pure returns (bytes32 out) {
        uint256 bitLen = data.length * 8;
        uint256 rem = (data.length + 17) % 128;
        uint256 padZeroLen = rem == 0 ? 0 : 128 - rem;
        uint256 totalLen = data.length + 1 + padZeroLen + 16;

        bytes memory padded = new bytes(totalLen);
        for (uint256 i = 0; i < data.length; i++) {
            padded[i] = data[i];
        }
        padded[data.length] = 0x80;
        // Comprimento em bits nos últimos 8 bytes (uint128 big-endian; bytes superiores permanecem zero).
        for (uint256 i = 0; i < 8; i++) {
            // forge-lint: disable-next-line(unsafe-typecast)
            padded[totalLen - 1 - i] = bytes1(uint8(bitLen >> (i * 8)));
        }

        uint64[8] memory h = [
            uint64(0x6a09e667f3bcc908),
            uint64(0xbb67ae8584caa73b),
            uint64(0x3c6ef372fe94f82b),
            uint64(0xa54ff53a5f1d36f1),
            uint64(0x510e527fade682d1),
            uint64(0x9b05688c2b3e6c1f),
            uint64(0x1f83d9abfb41bd6b),
            uint64(0x5be0cd19137e2179)
        ];

        uint64[80] memory k = _sha512Constants();
        uint64[80] memory w;

        unchecked {
            for (uint256 chunk = 0; chunk < totalLen; chunk += 128) {
                for (uint256 i = 0; i < 16; i++) {
                    w[i] = _readU64BeMem(padded, chunk + i * 8);
                }
                for (uint256 i = 16; i < 80; i++) {
                    uint64 s0 = _rotr64(w[i - 15], 1) ^ _rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
                    uint64 s1 = _rotr64(w[i - 2], 19) ^ _rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
                    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
                }
                _compressSha512Block(h, w, k);
            }
        }

        return bytes32((uint256(h[0]) << 192) | (uint256(h[1]) << 128) | (uint256(h[2]) << 64) | uint256(h[3]));
    }

    function _compressSha512Block(uint64[8] memory h, uint64[80] memory w, uint64[80] memory k) private pure {
        uint64[8] memory s = [h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]];
        unchecked {
            for (uint256 i = 0; i < 80; i++) {
                uint64 t1 = s[7] + (_rotr64(s[4], 14) ^ _rotr64(s[4], 18) ^ _rotr64(s[4], 41))
                    + ((s[4] & s[5]) ^ ((~s[4]) & s[6])) + k[i] + w[i];
                uint64 t2 = (_rotr64(s[0], 28) ^ _rotr64(s[0], 34) ^ _rotr64(s[0], 39))
                    + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));

                s[7] = s[6];
                s[6] = s[5];
                s[5] = s[4];
                s[4] = s[3] + t1;
                s[3] = s[2];
                s[2] = s[1];
                s[1] = s[0];
                s[0] = t1 + t2;
            }
            for (uint256 i = 0; i < 8; i++) {
                h[i] += s[i];
            }
        }
    }

    function _readI64Be(bytes calldata raw, uint256 offset) private pure returns (int64) {
        uint64 acc = 0;
        for (uint256 i = 0; i < 8; i++) {
            acc = (acc << 8) | uint64(uint8(raw[offset + i]));
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        return int64(acc);
    }

    function _readU64BeMem(bytes memory raw, uint256 offset) private pure returns (uint64 acc) {
        for (uint256 i = 0; i < 8; i++) {
            acc = (acc << 8) | uint64(uint8(raw[offset + i]));
        }
    }

    function _rotr64(uint64 x, uint64 n) private pure returns (uint64) {
        return (x >> n) | (x << (64 - n));
    }

    function _sqrt(uint256 x) private pure returns (uint256) {
        if (x == 0) return 0;
        uint256 z = (x + 1) / 2;
        uint256 y = x;
        while (z < y) {
            y = z;
            z = (x / z + z) / 2;
        }
        return y;
    }

    function _sha512Constants() private pure returns (uint64[80] memory k) {
        k[0] = 0x428a2f98d728ae22;
        k[1] = 0x7137449123ef65cd;
        k[2] = 0xb5c0fbcfec4d3b2f;
        k[3] = 0xe9b5dba58189dbbc;
        k[4] = 0x3956c25bf348b538;
        k[5] = 0x59f111f1b605d019;
        k[6] = 0x923f82a4af194f9b;
        k[7] = 0xab1c5ed5da6d8118;
        k[8] = 0xd807aa98a3030242;
        k[9] = 0x12835b0145706fbe;
        k[10] = 0x243185be4ee4b28c;
        k[11] = 0x550c7dc3d5ffb4e2;
        k[12] = 0x72be5d74f27b896f;
        k[13] = 0x80deb1fe3b1696b1;
        k[14] = 0x9bdc06a725c71235;
        k[15] = 0xc19bf174cf692694;
        k[16] = 0xe49b69c19ef14ad2;
        k[17] = 0xefbe4786384f25e3;
        k[18] = 0x0fc19dc68b8cd5b5;
        k[19] = 0x240ca1cc77ac9c65;
        k[20] = 0x2de92c6f592b0275;
        k[21] = 0x4a7484aa6ea6e483;
        k[22] = 0x5cb0a9dcbd41fbd4;
        k[23] = 0x76f988da831153b5;
        k[24] = 0x983e5152ee66dfab;
        k[25] = 0xa831c66d2db43210;
        k[26] = 0xb00327c898fb213f;
        k[27] = 0xbf597fc7beef0ee4;
        k[28] = 0xc6e00bf33da88fc2;
        k[29] = 0xd5a79147930aa725;
        k[30] = 0x06ca6351e003826f;
        k[31] = 0x142929670a0e6e70;
        k[32] = 0x27b70a8546d22ffc;
        k[33] = 0x2e1b21385c26c926;
        k[34] = 0x4d2c6dfc5ac42aed;
        k[35] = 0x53380d139d95b3df;
        k[36] = 0x650a73548baf63de;
        k[37] = 0x766a0abb3c77b2a8;
        k[38] = 0x81c2c92e47edaee6;
        k[39] = 0x92722c851482353b;
        k[40] = 0xa2bfe8a14cf10364;
        k[41] = 0xa81a664bbc423001;
        k[42] = 0xc24b8b70d0f89791;
        k[43] = 0xc76c51a30654be30;
        k[44] = 0xd192e819d6ef5218;
        k[45] = 0xd69906245565a910;
        k[46] = 0xf40e35855771202a;
        k[47] = 0x106aa07032bbd1b8;
        k[48] = 0x19a4c116b8d2d0c8;
        k[49] = 0x1e376c085141ab53;
        k[50] = 0x2748774cdf8eeb99;
        k[51] = 0x34b0bcb5e19b48a8;
        k[52] = 0x391c0cb3c5c95a63;
        k[53] = 0x4ed8aa4ae3418acb;
        k[54] = 0x5b9cca4f7763e373;
        k[55] = 0x682e6ff3d6b2b8a3;
        k[56] = 0x748f82ee5defb2fc;
        k[57] = 0x78a5636f43172f60;
        k[58] = 0x84c87814a1f0ab72;
        k[59] = 0x8cc702081a6439ec;
        k[60] = 0x90befffa23631e28;
        k[61] = 0xa4506cebde82bde9;
        k[62] = 0xbef9a3f7b2c67915;
        k[63] = 0xc67178f2e372532b;
        k[64] = 0xca273eceea26619c;
        k[65] = 0xd186b8c721c0c207;
        k[66] = 0xeada7dd6cde0eb1e;
        k[67] = 0xf57d4f7fee6ed178;
        k[68] = 0x06f067aa72176fba;
        k[69] = 0x0a637dc5a2c898a6;
        k[70] = 0x113f9804bef90dae;
        k[71] = 0x1b710b35131c471b;
        k[72] = 0x28db77f523047d84;
        k[73] = 0x32caab7b40c72493;
        k[74] = 0x3c9ebe0a15c9bebc;
        k[75] = 0x431d67c49c100d4c;
        k[76] = 0x4cc5d4becb3e42b6;
        k[77] = 0x597f299cfc657e2a;
        k[78] = 0x5fcb6fab3ad6faec;
        k[79] = 0x6c44198c4a475817;
    }
}
