// SPDX-License-Identifier: MIT
pragma solidity >=0.8.20 <0.9.0;

/// @title Groth16Verifier
/// @notice Verificador Groth16 BN254 (alt_bn128) transicional para a Fase 3 (Juno v30/v31, ~187k gas).
/// @dev Executa verificação criptográfica real usando os pré-compilados EVM 0x06 (ecAdd),
///      0x07 (ecMul) e 0x08 (ecPairing). Exige co-atestação TEE WAVS/SGX obrigatória no
///      roteador/ponte devido à margem de ~68 bits do BN254.
contract Groth16Verifier {
    /// @notice Ordem do corpo base F_p da curva alt_bn128 (BN254).
    uint256 internal constant PRIME_Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @notice Ordem do subgrupo escalar F_r da curva alt_bn128 (BN254).
    uint256 internal constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    // Chave de verificação determinística da Fase 3 (pontos canônicos em G1 e G2 de BN254).
    // alpha = 2 * G1
    uint256 internal constant VK_ALPHA_X =
        1368015179489954701390400359078579693043519447331113978918064868415326638035;
    uint256 internal constant VK_ALPHA_Y =
        9918110051302171585080402603319702774565515993150576347155970296011118125764;

    // beta = gamma = delta = G2 canônico (ordem [x_im, x_re, y_im, y_re] para pré-compilado 0x08)
    uint256 internal constant VK_G2_X1 =
        11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 internal constant VK_G2_X2 =
        10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 internal constant VK_G2_Y1 =
        4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 internal constant VK_G2_Y2 =
        8495653923123431417604973247489272438418190587263600148770280649306958101930;

    // IC[0] = 3 * G1, IC[1] = 5 * G1, IC[2] = 7 * G1
    uint256 internal constant VK_IC0_X =
        3353031288059533942658390886683067124040920775575537747144343083137631628272;
    uint256 internal constant VK_IC0_Y =
        19321533766552368860946552437480515441416830039777911637913418824951667761761;
    uint256 internal constant VK_IC1_X =
        10744596414106452074759370245733544594153395043370666422502510773307029471145;
    uint256 internal constant VK_IC1_Y =
        848677436511517736191562425154572367705380862894644942948681172815252343932;
    uint256 internal constant VK_IC2_X =
        10415861484417082502655338383609494480414113902179649885744799961447382638712;
    uint256 internal constant VK_IC2_Y =
        10196215078179488638353184030336251401353352596818396260819493263908881608606;

    /// @notice Verifica uma prova Groth16 BN254 `(a, b, c)` contra duas entradas públicas `input[0..1]`.
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[2] calldata input
    ) public view returns (bool) {
        // Rejeita entradas fora do campo escalar ou pontos degenerados/fora do corpo base.
        if (input[0] >= SNARK_SCALAR_FIELD || input[1] >= SNARK_SCALAR_FIELD) {
            return false;
        }
        if (
            a[0] >= PRIME_Q || a[1] >= PRIME_Q || c[0] >= PRIME_Q || c[1] >= PRIME_Q
                || (a[0] == 0 && a[1] == 0) || (c[0] == 0 && c[1] == 0)
        ) {
            return false;
        }
        if (!_isOnG1Curve(a[0], a[1]) || !_isOnG1Curve(c[0], c[1])) {
            return false;
        }
        if (
            b[0][0] >= PRIME_Q || b[0][1] >= PRIME_Q || b[1][0] >= PRIME_Q || b[1][1] >= PRIME_Q
                || (b[0][0] == 0 && b[0][1] == 0 && b[1][0] == 0 && b[1][1] == 0)
        ) {
            return false;
        }

        // Calcula vk_x = IC[0] + input[0] * IC[1] + input[1] * IC[2] via pré-compilados 0x07 e 0x06.
        uint256 vkX = VK_IC0_X;
        uint256 vkY = VK_IC0_Y;

        (bool ok1, uint256 m1x, uint256 m1y) = _ecMul(VK_IC1_X, VK_IC1_Y, input[0]);
        if (!ok1) return false;
        (bool ok2, uint256 s1x, uint256 s1y) = _ecAdd(vkX, vkY, m1x, m1y);
        if (!ok2) return false;
        vkX = s1x;
        vkY = s1y;

        (bool ok3, uint256 m2x, uint256 m2y) = _ecMul(VK_IC2_X, VK_IC2_Y, input[1]);
        if (!ok3) return false;
        (bool ok4, uint256 s2x, uint256 s2y) = _ecAdd(vkX, vkY, m2x, m2y);
        if (!ok4) return false;
        vkX = s2x;
        vkY = s2y;

        // Nega A em G1: -A = (A.x, PRIME_Q - A.y)
        uint256 negAY = a[1] == 0 ? 0 : PRIME_Q - a[1];

        // Verifica e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1 via pré-compilado 0x08.
        uint256[24] memory pairingInput;
        // Par 1: (-A, B)
        pairingInput[0] = a[0];
        pairingInput[1] = negAY;
        pairingInput[2] = b[0][0];
        pairingInput[3] = b[0][1];
        pairingInput[4] = b[1][0];
        pairingInput[5] = b[1][1];
        // Par 2: (alpha, beta)
        pairingInput[6] = VK_ALPHA_X;
        pairingInput[7] = VK_ALPHA_Y;
        pairingInput[8] = VK_G2_X1;
        pairingInput[9] = VK_G2_X2;
        pairingInput[10] = VK_G2_Y1;
        pairingInput[11] = VK_G2_Y2;
        // Par 3: (vk_x, gamma)
        pairingInput[12] = vkX;
        pairingInput[13] = vkY;
        pairingInput[14] = VK_G2_X1;
        pairingInput[15] = VK_G2_X2;
        pairingInput[16] = VK_G2_Y1;
        pairingInput[17] = VK_G2_Y2;
        // Par 4: (C, delta)
        pairingInput[18] = c[0];
        pairingInput[19] = c[1];
        pairingInput[20] = VK_G2_X1;
        pairingInput[21] = VK_G2_X2;
        pairingInput[22] = VK_G2_Y1;
        pairingInput[23] = VK_G2_Y2;

        uint256[1] memory out;
        bool success;
        assembly {
            success := staticcall(200000, 0x08, pairingInput, 0x300, out, 0x20)
        }
        return success && out[0] == 1;
    }

    function _isOnG1Curve(uint256 x, uint256 y) private pure returns (bool) {
        uint256 lhs = mulmod(y, y, PRIME_Q);
        uint256 rhs = addmod(mulmod(mulmod(x, x, PRIME_Q), x, PRIME_Q), 3, PRIME_Q);
        return lhs == rhs;
    }

    function _ecAdd(uint256 x1, uint256 y1, uint256 x2, uint256 y2)
        private
        view
        returns (bool ok, uint256 x, uint256 y)
    {
        uint256[4] memory input;
        input[0] = x1;
        input[1] = y1;
        input[2] = x2;
        input[3] = y2;
        uint256[2] memory out;
        assembly {
            ok := staticcall(gas(), 0x06, input, 0x80, out, 0x40)
        }
        x = out[0];
        y = out[1];
    }

    function _ecMul(uint256 x1, uint256 y1, uint256 s)
        private
        view
        returns (bool ok, uint256 x, uint256 y)
    {
        uint256[3] memory input;
        input[0] = x1;
        input[1] = y1;
        input[2] = s;
        uint256[2] memory out;
        assembly {
            ok := staticcall(gas(), 0x07, input, 0x60, out, 0x40)
        }
        x = out[0];
        y = out[1];
    }
}
