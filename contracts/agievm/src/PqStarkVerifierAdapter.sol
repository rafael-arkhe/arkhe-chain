// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PqStarkVerifierAdapter
/// @notice Verificador recursivo SNARK-over-STARK para o esquema `PROOF_SCHEME_PQ_STARK_HASH`
///         com chave de verificação imutável fixada na implantação.
/// @dev Vincula `PQ_STARK_DOMAIN`, `pinnedImageId`, o compromisso STARK (`starkCommitment`) e
///      as entradas públicas canônicas (`publicInputs`) às entradas públicas do circuito recursivo
///      verificado via pré-compilados nativos EIP-196/EIP-197 (`0x06`, `0x07`, `0x08`).
///      Rejeita qualquer envelope legado de ramo Merkle Keccak-256 forjado pelo chamador.
contract PqStarkVerifierAdapter is IProofSchemeVerifier {
    bytes32 public constant PQ_STARK_DOMAIN = keccak256("ARKHE-PQ-STARK-HASH-V1");

    /// @notice Ordem do campo base F_p da curva BN254 (alt_bn128) para o wrapper recursivo.
    uint256 internal constant PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @notice Ordem do subgrupo escalar F_r da curva BN254.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @notice Tamanho exato do envelope estático:
    ///         `abi.encode(bytes32 imageId, bytes32 starkCommitment, uint256[2] a, uint256[2][2] b, uint256[2] c)`.
    uint256 internal constant PROOF_ENVELOPE_BYTES = 320;

    error InvalidVerifyingKey();

    struct G1Point {
        uint256 x;
        uint256 y;
    }

    /// @notice Identificador de imagem do circuito STARK fixado.
    bytes32 public immutable pinnedImageId;

    /// @notice Resumo criptográfico imutável da chave de verificação recursiva fixada.
    bytes32 public immutable verifyingKeyHash;

    /// @dev Ponteiro SSTORE2 imutável contendo os 20 words (640 bytes) da VK recursiva:
    ///      `[alpha1(2), beta2(4), gamma2(4), delta2(4), ic0(2), ic1(2), ic2(2)]`.
    address private immutable _vkPointer;

    constructor(
        bytes32 pinnedImageId_,
        uint256[2] memory alpha1_,
        uint256[2][2] memory beta2_,
        uint256[2][2] memory gamma2_,
        uint256[2][2] memory delta2_,
        uint256[2][3] memory ic_
    ) {
        if (pinnedImageId_ == bytes32(0)) {
            revert InvalidVerifyingKey();
        }
        if (!_isValidG1(alpha1_[0], alpha1_[1]) || !_isValidG2(beta2_) || !_isValidG2(gamma2_) || !_isValidG2(delta2_))
        {
            revert InvalidVerifyingKey();
        }
        for (uint256 i = 0; i < 3; i++) {
            if (!_isValidG1(ic_[i][0], ic_[i][1])) {
                revert InvalidVerifyingKey();
            }
        }

        bytes memory packedVk = abi.encode(alpha1_, beta2_, gamma2_, delta2_, ic_);
        address pointer = _writeDataContract(packedVk);
        if (pointer == address(0)) {
            revert InvalidVerifyingKey();
        }

        pinnedImageId = pinnedImageId_;
        verifyingKeyHash = keccak256(abi.encode(pinnedImageId_, packedVk));
        _vkPointer = pointer;
    }

    /// @inheritdoc IProofSchemeVerifier
    /// @dev `proofEnvelope` é codificado estaticamente como:
    ///      `abi.encode(bytes32 imageId, bytes32 starkCommitment, uint256[2] a, uint256[2][2] b, uint256[2] c)`.
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }
        if (publicInputs.length == 0 || proofEnvelope.length != PROOF_ENVELOPE_BYTES) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        (bytes32 imageId, bytes32 starkCommitment, uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) =
            abi.decode(proofEnvelope, (bytes32, bytes32, uint256[2], uint256[2][2], uint256[2]));

        if (imageId != pinnedImageId || starkCommitment == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }
        if (!_isValidG1(a[0], a[1]) || !_isValidG2(b) || !_isValidG1(c[0], c[1])) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        // Vincula domínio, imagem fixada, compromisso STARK e entradas públicas ao circuito recursivo.
        uint256 pub0 = uint256(keccak256(abi.encode(PQ_STARK_DOMAIN, imageId, starkCommitment))) % SNARK_SCALAR_FIELD;
        uint256 pub1 = uint256(keccak256(abi.encode(publicInputs))) % SNARK_SCALAR_FIELD;

        address pointer = _vkPointer;
        uint256[20] memory vk;
        assembly {
            extcodecopy(pointer, vk, 1, 640)
        }

        G1Point memory vkX = G1Point(vk[14], vk[15]);
        bool ok;
        G1Point memory term;

        (term, ok) = _ecMul(G1Point(vk[16], vk[17]), pub0);
        if (!ok) return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        (vkX, ok) = _ecAdd(vkX, term);
        if (!ok) return (false, ReasonCodes.REJECTED_INVALID_PROOF);

        (term, ok) = _ecMul(G1Point(vk[18], vk[19]), pub1);
        if (!ok) return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        (vkX, ok) = _ecAdd(vkX, term);
        if (!ok) return (false, ReasonCodes.REJECTED_INVALID_PROOF);

        G1Point memory negA = _negateG1(G1Point(a[0], a[1]));

        uint256[24] memory pairingInput;
        pairingInput[0] = negA.x;
        pairingInput[1] = negA.y;
        pairingInput[2] = b[0][0];
        pairingInput[3] = b[0][1];
        pairingInput[4] = b[1][0];
        pairingInput[5] = b[1][1];

        pairingInput[6] = vk[0];
        pairingInput[7] = vk[1];
        pairingInput[8] = vk[2];
        pairingInput[9] = vk[3];
        pairingInput[10] = vk[4];
        pairingInput[11] = vk[5];

        pairingInput[12] = vkX.x;
        pairingInput[13] = vkX.y;
        pairingInput[14] = vk[6];
        pairingInput[15] = vk[7];
        pairingInput[16] = vk[8];
        pairingInput[17] = vk[9];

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
        if (!success || out[0] != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _writeDataContract(bytes memory data) internal returns (address pointer) {
        bytes memory runtimeCode = abi.encodePacked(bytes1(0x00), data);
        // forge-lint: disable-next-line(unsafe-typecast)
        bytes memory initCode =
            abi.encodePacked(hex"61", uint16(runtimeCode.length), hex"80600c6000396000f3", runtimeCode);
        assembly {
            pointer := create(0, add(initCode, 32), mload(initCode))
        }
    }

    function _isValidG1(uint256 x, uint256 y) internal pure returns (bool) {
        if (x == 0 && y == 0) return false;
        return x < PRIME_Q && y < PRIME_Q;
    }

    function _isValidG2(uint256[2][2] memory p) internal pure returns (bool) {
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

    function _ecAdd(G1Point memory p1, G1Point memory p2) internal view returns (G1Point memory r, bool success) {
        uint256[4] memory input;
        input[0] = p1.x;
        input[1] = p1.y;
        input[2] = p2.x;
        input[3] = p2.y;
        assembly {
            success := staticcall(gas(), 0x06, input, 0x80, r, 0x40)
        }
    }

    function _ecMul(G1Point memory p, uint256 s) internal view returns (G1Point memory r, bool success) {
        uint256[3] memory input;
        input[0] = p.x;
        input[1] = p.y;
        input[2] = s;
        assembly {
            success := staticcall(gas(), 0x07, input, 0x60, r, 0x40)
        }
    }
}
