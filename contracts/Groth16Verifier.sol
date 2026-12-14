// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Groth16Verifier
/// @notice Verificador Groth16 sobre BN254 em produção utilizando pré-compilados EVM
///         (0x06 ecAdd, 0x07 ecMul e 0x08 ecPairing) com chave de verificação configurável
///         sob governança. Opera estritamente em modo fail-closed.
contract Groth16Verifier {
    /// @notice Ordem do corpo base F_p da curva BN254 (alt_bn128).
    uint256 internal constant PRIME_Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @notice Ordem do subgrupo escalar F_r da curva BN254.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct G1Point {
        uint256 x;
        uint256 y;
    }

    /// @dev Convenção EIP-197: x = [x_im, x_re], y = [y_im, y_re].
    struct G2Point {
        uint256[2] x;
        uint256[2] y;
    }

    struct VerifyingKey {
        G1Point alpha1;
        G2Point beta2;
        G2Point gamma2;
        G2Point delta2;
        G1Point[3] ic;
    }

    error Unauthorized();
    error InvalidVerifyingKey();

    event VerifyingKeyUpdated(bytes32 indexed vkHash, address indexed updatedBy);

    address public immutable governance;
    bool public vkConfigured;
    bytes32 public verifyingKeyHash;
    /// @dev Ponteiro SSTORE2 contendo os 20 words (640 bytes) da chave de verificação:
    ///      [alpha1(2), beta2(4), gamma2(4), delta2(4), ic0(2), ic1(2), ic2(2)].
    address public vkPointer;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_) {
        if (governance_ == address(0)) revert Unauthorized();
        governance = governance_;
    }

    /// @notice Configura ou rotaciona a chave de verificação Groth16 BN254 sob governança.
    /// @dev Armazena os 20 words (640 bytes) em bytecode imutável (padrão SSTORE2) para
    ///      evitar ~40k gas de SLOAD frio durante `verifyProof`.
    function setVerifyingKey(
        uint256[2] calldata alpha1,
        uint256[2][2] calldata beta2,
        uint256[2][2] calldata gamma2,
        uint256[2][2] calldata delta2,
        uint256[2][3] calldata ic
    ) external onlyGovernance {
        if (!_isValidG1(alpha1[0], alpha1[1])) revert InvalidVerifyingKey();
        if (!_isValidG2(beta2)) revert InvalidVerifyingKey();
        if (!_isValidG2(gamma2)) revert InvalidVerifyingKey();
        if (!_isValidG2(delta2)) revert InvalidVerifyingKey();
        for (uint256 i = 0; i < 3; i++) {
            if (!_isValidG1(ic[i][0], ic[i][1])) revert InvalidVerifyingKey();
        }

        bytes memory packedVk = abi.encode(alpha1, beta2, gamma2, delta2, ic);
        address pointer = _writeDataContract(packedVk);
        if (pointer == address(0)) revert InvalidVerifyingKey();

        vkPointer = pointer;
        vkConfigured = true;
        bytes32 vkHash = keccak256(packedVk);
        verifyingKeyHash = vkHash;
        emit VerifyingKeyUpdated(vkHash, msg.sender);
    }

    /// @notice Verifica uma prova Groth16 BN254 com 2 entradas públicas usando os pré-compilados
    ///         EIP-196/EIP-197 (`0x06`, `0x07`, `0x08`).
    /// @dev Verifica: e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1.
    function verifyProof(
        uint256[2] calldata a,
        uint256[2][2] calldata b,
        uint256[2] calldata c,
        uint256[2] calldata input
    ) external view returns (bool) {
        address pointer = vkPointer;
        if (pointer == address(0)) {
            return false;
        }

        // Valida entradas escalares dentro de F_r.
        if (input[0] >= SNARK_SCALAR_FIELD || input[1] >= SNARK_SCALAR_FIELD) {
            return false;
        }

        // Valida coordenadas de pontos da prova em F_p e rejeita ponto no infinito.
        if (
            !_isValidG1(a[0], a[1]) || !_isValidG2(b) || !_isValidG1(c[0], c[1])
        ) {
            return false;
        }

        // Carrega os 20 words da VK com um único extcodecopy (pula 1 byte do opcode STOP).
        uint256[20] memory vk;
        assembly {
            extcodecopy(pointer, vk, 1, 640)
        }

        // Calcula vk_x = IC[0] + input[0] * IC[1] + input[1] * IC[2].
        G1Point memory vkX = G1Point(vk[14], vk[15]);
        bool ok;
        G1Point memory term;

        (term, ok) = _ecMul(G1Point(vk[16], vk[17]), input[0]);
        if (!ok) return false;
        (vkX, ok) = _ecAdd(vkX, term);
        if (!ok) return false;

        (term, ok) = _ecMul(G1Point(vk[18], vk[19]), input[1]);
        if (!ok) return false;
        (vkX, ok) = _ecAdd(vkX, term);
        if (!ok) return false;

        // Nega A em G1: -A = (A.x, PRIME_Q - A.y).
        G1Point memory negA = _negateG1(G1Point(a[0], a[1]));

        // Monta os 4 pares (24 palavras de 32 bytes = 768 bytes) para o pré-compilado 0x08.
        uint256[24] memory pairingInput;

        // Par 0: (-A, B)
        pairingInput[0] = negA.x;
        pairingInput[1] = negA.y;
        pairingInput[2] = b[0][0];
        pairingInput[3] = b[0][1];
        pairingInput[4] = b[1][0];
        pairingInput[5] = b[1][1];

        // Par 1: (alpha1, beta2)
        pairingInput[6] = vk[0];
        pairingInput[7] = vk[1];
        pairingInput[8] = vk[2];
        pairingInput[9] = vk[3];
        pairingInput[10] = vk[4];
        pairingInput[11] = vk[5];

        // Par 2: (vk_x, gamma2)
        pairingInput[12] = vkX.x;
        pairingInput[13] = vkX.y;
        pairingInput[14] = vk[6];
        pairingInput[15] = vk[7];
        pairingInput[16] = vk[8];
        pairingInput[17] = vk[9];

        // Par 3: (C, delta2)
        pairingInput[18] = c[0];
        pairingInput[19] = c[1];
        pairingInput[20] = vk[10];
        pairingInput[21] = vk[11];
        pairingInput[22] = vk[12];
        pairingInput[23] = vk[13];

        uint256[1] memory out;
        bool success;
        assembly {
            success := staticcall(gas(), 0x08, pairingInput, 0x300, out, 0x20)
        }
        return success && out[0] == 1;
    }

    function _writeDataContract(bytes memory data) internal returns (address pointer) {
        // Prefixo STOP (0x00) impede execução direta do contrato de dados.
        bytes memory runtimeCode = abi.encodePacked(bytes1(0x00), data);
        // Initcode minimalista: PUSH2 len, DUP1, PUSH1 12, PUSH1 0, CODECOPY, PUSH1 0, RETURN.
        bytes memory initCode = abi.encodePacked(
            hex"61", uint16(runtimeCode.length), hex"80600c6000396000f3", runtimeCode
        );
        assembly {
            pointer := create(0, add(initCode, 32), mload(initCode))
        }
    }

    function _isValidG1(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 && y == 0) return false;
        return x < PRIME_Q && y < PRIME_Q;
    }

    function _isValidG2(uint256[2][2] calldata p) internal pure returns (bool) {
        if (p[0][0] == 0 && p[0][1] == 0 && p[1][0] == 0 && p[1][1] == 0) {
            return false;
        }
        return p[0][0] < PRIME_Q && p[0][1] < PRIME_Q && p[1][0] < PRIME_Q && p[1][1] < PRIME_Q;
    }

    function _negateG1(G1Point memory p) internal pure returns (G1Point memory) {
        if (p.x == 0 && p.y == 0) {
            return G1Point(0, 0);
        }
        return G1Point(p.x, PRIME_Q - (p.y % PRIME_Q));
    }

    function _ecAdd(G1Point memory p1, G1Point memory p2)
        internal
        view
        returns (G1Point memory r, bool success)
    {
        uint256[4] memory input;
        input[0] = p1.x;
        input[1] = p1.y;
        input[2] = p2.x;
        input[3] = p2.y;
        assembly {
            success := staticcall(gas(), 0x06, input, 0x80, r, 0x40)
        }
    }

    function _ecMul(G1Point memory p, uint256 s)
        internal
        view
        returns (G1Point memory r, bool success)
    {
        uint256[3] memory input;
        input[0] = p.x;
        input[1] = p.y;
        input[2] = s;
        assembly {
            success := staticcall(gas(), 0x07, input, 0x60, r, 0x40)
        }
    }
}
