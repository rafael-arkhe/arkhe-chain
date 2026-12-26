// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title ArkheZkVerifier
 * @notice Shared BN254 Groth16 SNARK verifier aligned with canonical RISC Zero 3.1.0
 *         (`risc0-groth16 3.0.6`) receipts, with governance-controlled versioned program
 *         verification keys (image IDs).
 *
 * @dev Public inputs layout (5 BN254 scalar field elements matching `risc0-groth16 3.0.6`):
 *      - input[0]: a0 = low 128 bits of byte-reversed `controlRoot`
 *      - input[1]: a1 = high 128 bits of byte-reversed `controlRoot`
 *      - input[2]: c0 = low 128 bits of byte-reversed `claimDigest`
 *      - input[3]: c1 = high 128 bits of byte-reversed `claimDigest`
 *      - input[4]: id = uint256(byte-reversed `bn254ControlId`)
 *
 *      Where `claimDigest = ReceiptClaim::ok(programVKey, sha256(publicValues)).digest()`.
 *      `IC[0] + a0*IC[1] + a1*IC[2] + id*IC[5]` is precomputed in the constructor so
 *      `verifyProof` only performs 2 ecMul + 2 ecAdd + 1 ecPairing (~220k gas).
 */
contract ArkheZkVerifier is IZkVerifier {
    /// @dev BN254 base field prime p.
    uint256 public constant PRIME_Q = 21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @dev BN254 scalar field order r.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev RISC Zero 3.1.0 (`risc0-circuit-recursion 4.1.0`) ALLOWED_CONTROL_ROOT.
    bytes32 public constant RISC0_ALLOWED_CONTROL_ROOT =
        0xe6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d;

    /// @dev RISC Zero 3.1.0 (`risc0-circuit-recursion 4.1.0`) BN254_IDENTITY_CONTROL_ID.
    bytes32 public constant RISC0_BN254_CONTROL_ID = 0xde81d091ba14062acb5023b3b36deee95624e3fd47475cb7ff64aed5f9eac20a;

    /// @dev RISC Zero 3.1.0 `bytes4(Groth16ReceiptVerifierParameters::default().digest())`.
    bytes4 public constant RISC0_SELECTOR = 0xe71e6620;

    /// @dev Tagged struct constants matching `risc0-binfmt 3.0.6` and `risc0-zkvm 3.1.0`.
    bytes32 private constant TAG_SYSTEM_STATE = sha256("risc0.SystemState");
    bytes32 private constant TAG_OUTPUT = sha256("risc0.Output");
    bytes32 private constant TAG_RECEIPT_CLAIM = sha256("risc0.ReceiptClaim");

    struct VerifyingKey {
        bytes32 controlRoot;
        bytes32 bn254ControlId;
        bytes4 selector;
        uint256[2] alpha1;
        uint256[2][2] beta2;
        uint256[2][2] gamma2;
        uint256[2][2] delta2;
        uint256[2] ic0;
        uint256[2] ic1;
        uint256[2] ic2;
        uint256[2] ic3;
        uint256[2] ic4;
        uint256[2] ic5;
    }

    address public governance;

    bytes32 public immutable controlRoot;
    bytes32 public immutable bn254ControlId;
    bytes4 public immutable selector;
    bytes32 public immutable systemStateZeroDigest;

    // Immutable Groth16 verifying key components for the RISC Zero BN254 wrapper circuit.
    uint256 private immutable _alpha1X;
    uint256 private immutable _alpha1Y;
    uint256 private immutable _beta2X1;
    uint256 private immutable _beta2X2;
    uint256 private immutable _beta2Y1;
    uint256 private immutable _beta2Y2;
    uint256 private immutable _gamma2X1;
    uint256 private immutable _gamma2X2;
    uint256 private immutable _gamma2Y1;
    uint256 private immutable _gamma2Y2;
    uint256 private immutable _delta2X1;
    uint256 private immutable _delta2X2;
    uint256 private immutable _delta2Y1;
    uint256 private immutable _delta2Y2;

    // Precomputed constant linear combination: IC[0] + a0*IC[1] + a1*IC[2] + id*IC[5]
    uint256 private immutable _vkXBaseX;
    uint256 private immutable _vkXBaseY;

    // Dynamic claimDigest halves (c0, c1) multiply IC[3] and IC[4].
    uint256 private immutable _ic3X;
    uint256 private immutable _ic3Y;
    uint256 private immutable _ic4X;
    uint256 private immutable _ic4Y;

    mapping(bytes32 => bytes32) public override activeVKeys;
    mapping(bytes32 => uint256) public override vkeyVersions;
    mapping(bytes32 => mapping(uint256 => bytes32)) public versionedVKeys;

    error UnauthorizedGovernance();
    error ZeroAddress();
    error InvalidProgramVKey();
    error InvalidVerifyingKey();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event ProgramVKeyRotated(bytes32 indexed programId, uint256 indexed version, bytes32 previousVKey, bytes32 newVKey);

    modifier onlyGovernance() {
        if (msg.sender != governance) revert UnauthorizedGovernance();
        _;
    }

    constructor(address initialGovernance, VerifyingKey memory vk) {
        if (initialGovernance == address(0)) revert ZeroAddress();
        if (vk.controlRoot == bytes32(0) || vk.bn254ControlId == bytes32(0) || vk.selector == bytes4(0)) {
            revert InvalidVerifyingKey();
        }
        if (
            _isZeroPoint(vk.alpha1) || _isZeroPoint(vk.ic0) || _isZeroPoint(vk.ic1) || _isZeroPoint(vk.ic2)
                || _isZeroPoint(vk.ic3) || _isZeroPoint(vk.ic4) || _isZeroPoint(vk.ic5)
        ) {
            revert InvalidVerifyingKey();
        }
        if (
            vk.alpha1[0] >= PRIME_Q || vk.alpha1[1] >= PRIME_Q || vk.ic0[0] >= PRIME_Q || vk.ic0[1] >= PRIME_Q
                || vk.ic1[0] >= PRIME_Q || vk.ic1[1] >= PRIME_Q || vk.ic2[0] >= PRIME_Q || vk.ic2[1] >= PRIME_Q
                || vk.ic3[0] >= PRIME_Q || vk.ic3[1] >= PRIME_Q || vk.ic4[0] >= PRIME_Q || vk.ic4[1] >= PRIME_Q
                || vk.ic5[0] >= PRIME_Q || vk.ic5[1] >= PRIME_Q
        ) {
            revert InvalidVerifyingKey();
        }

        uint256 bn254IdScalar = uint256(reverseBytes32(vk.bn254ControlId));
        if (bn254IdScalar >= SNARK_SCALAR_FIELD) {
            revert InvalidVerifyingKey();
        }

        governance = initialGovernance;
        controlRoot = vk.controlRoot;
        bn254ControlId = vk.bn254ControlId;
        selector = vk.selector;
        systemStateZeroDigest = sha256(abi.encodePacked(TAG_SYSTEM_STATE, bytes32(0), bytes4(0), bytes2(0x0100)));

        _alpha1X = vk.alpha1[0];
        _alpha1Y = vk.alpha1[1];
        _beta2X1 = vk.beta2[0][0];
        _beta2X2 = vk.beta2[0][1];
        _beta2Y1 = vk.beta2[1][0];
        _beta2Y2 = vk.beta2[1][1];
        _gamma2X1 = vk.gamma2[0][0];
        _gamma2X2 = vk.gamma2[0][1];
        _gamma2Y1 = vk.gamma2[1][0];
        _gamma2Y2 = vk.gamma2[1][1];
        _delta2X1 = vk.delta2[0][0];
        _delta2X2 = vk.delta2[0][1];
        _delta2Y1 = vk.delta2[1][0];
        _delta2Y2 = vk.delta2[1][1];
        _ic3X = vk.ic3[0];
        _ic3Y = vk.ic3[1];
        _ic4X = vk.ic4[0];
        _ic4Y = vk.ic4[1];

        // Precompute vkXBase = IC[0] + a0 * IC[1] + a1 * IC[2] + id * IC[5]
        (uint256 a0, uint256 a1) = splitDigest(vk.controlRoot);
        (bool ok1, uint256[2] memory m1) = _ecMul(vk.ic1, a0);
        (bool ok2, uint256[2] memory acc) = _ecAdd(vk.ic0, m1);
        (bool ok3, uint256[2] memory m2) = _ecMul(vk.ic2, a1);
        (bool ok4, uint256[2] memory acc2) = _ecAdd(acc, m2);
        (bool ok5, uint256[2] memory m5) = _ecMul(vk.ic5, bn254IdScalar);
        (bool ok6, uint256[2] memory base) = _ecAdd(acc2, m5);
        if (!ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6) {
            revert InvalidVerifyingKey();
        }
        _vkXBaseX = base[0];
        _vkXBaseY = base[1];

        emit GovernanceUpdated(address(0), initialGovernance);
    }

    /**
     * @notice Returns the canonical RISC Zero 3.1.0 (`risc0-groth16 3.0.6`) BN254 Groth16 verifying key.
     */
    function risc0VerifyingKey() public pure returns (VerifyingKey memory vk) {
        return Risc0Groth16VerifyingKey.verifyingKey();
    }

    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    function rotateProgramVKey(bytes32 programId, bytes32 newVKey) external override onlyGovernance {
        if (programId == bytes32(0) || newVKey == bytes32(0)) {
            revert InvalidProgramVKey();
        }

        bytes32 previous = activeVKeys[programId];
        uint256 nextVersion = vkeyVersions[programId] + 1;
        activeVKeys[programId] = newVKey;
        vkeyVersions[programId] = nextVersion;
        versionedVKeys[programId][nextVersion] = newVKey;

        emit ProgramVKeyRotated(programId, nextVersion, previous, newVKey);
    }

    /**
     * @notice Reverses the byte order of a 32-byte digest (little-endian <-> big-endian).
     */
    function reverseBytes32(bytes32 input) public pure returns (bytes32 out) {
        uint256 v = uint256(input);
        uint256 r = 0;
        for (uint256 i = 0; i < 32; i++) {
            r = (r << 8) | (v & 0xff);
            v >>= 8;
        }
        out = bytes32(r);
    }

    /**
     * @notice Splits a 32-byte digest into two 128-bit BN254 scalars matching `risc0_groth16::split_digest`.
     */
    function splitDigest(bytes32 digest) public pure returns (uint256 low128, uint256 high128) {
        uint256 reversed = uint256(reverseBytes32(digest));
        low128 = uint256(uint128(reversed));
        high128 = reversed >> 128;
    }

    /**
     * @notice Computes the canonical RISC Zero `ReceiptClaim::ok(imageId, journalDigest).digest()`.
     */
    function computeClaimDigest(bytes32 imageId, bytes32 journalDigest) public view returns (bytes32) {
        bytes32 outputDigest = sha256(abi.encodePacked(TAG_OUTPUT, journalDigest, bytes32(0), bytes2(0x0200)));
        return sha256(
            abi.encodePacked(
                TAG_RECEIPT_CLAIM,
                bytes32(0),
                imageId,
                systemStateZeroDigest,
                outputDigest,
                bytes4(0),
                bytes4(0),
                bytes2(0x0400)
            )
        );
    }

    /**
     * @notice Verifies a canonical RISC Zero BN254 Groth16 proof over `(programVKey, publicValues)`.
     * @dev Accepts either:
     *      - 260-byte canonical seal: `selector(4) || proof(256)` (verifies `selector == this.selector`)
     *      - 256-byte raw Groth16 proof: `(A.x, A.y, B.x1, B.x2, B.y1, B.y2, C.x, C.y)`
     */
    function verifyProof(bytes32 programVKey, bytes calldata publicValues, bytes calldata proofBytes)
        external
        view
        override
        returns (bool)
    {
        if (programVKey == bytes32(0)) {
            return false;
        }

        uint256 proofOffset;
        if (proofBytes.length == 260) {
            if (bytes4(proofBytes[:4]) != selector) {
                return false;
            }
            proofOffset = 4;
        } else if (proofBytes.length == 256) {
            proofOffset = 0;
        } else {
            return false;
        }

        uint256[8] memory proof;
        assembly {
            calldatacopy(proof, add(proofBytes.offset, proofOffset), 256)
        }

        // Validate all proof coordinates are strictly within BN254 base field Fq.
        for (uint256 i = 0; i < 8; i++) {
            if (proof[i] >= PRIME_Q) {
                return false;
            }
        }
        // Reject identity/zero points for A and C.
        if ((proof[0] == 0 && proof[1] == 0) || (proof[6] == 0 && proof[7] == 0)) {
            return false;
        }

        bytes32 claimDigest = computeClaimDigest(programVKey, sha256(publicValues));
        (uint256 c0, uint256 c1) = splitDigest(claimDigest);

        // Compute vk_x = vkXBase + c0 * IC[3] + c1 * IC[4]
        (bool ok1, uint256[2] memory mul3) = _ecMul([_ic3X, _ic3Y], c0);
        if (!ok1) return false;

        (bool ok2, uint256[2] memory vkX) = _ecAdd([_vkXBaseX, _vkXBaseY], mul3);
        if (!ok2) return false;

        (bool ok3, uint256[2] memory mul4) = _ecMul([_ic4X, _ic4Y], c1);
        if (!ok3) return false;

        (bool ok4, uint256[2] memory vkXFinal) = _ecAdd(vkX, mul4);
        if (!ok4) return false;

        // Negate A on BN254 G1: -(x, y) = (x, (PRIME_Q - y) % PRIME_Q)
        uint256 negAy = proof[1] == 0 ? 0 : PRIME_Q - proof[1];

        // Prepare 4-pair input (24 uint256 words = 768 bytes) for precompile 0x08 (ecPairing):
        // (-A, B), (alpha1, beta2), (vkXFinal, gamma2), (C, delta2)
        uint256[24] memory input;
        // Pair 1: (-A, B)
        input[0] = proof[0];
        input[1] = negAy;
        input[2] = proof[2];
        input[3] = proof[3];
        input[4] = proof[4];
        input[5] = proof[5];

        // Pair 2: (alpha1, beta2)
        input[6] = _alpha1X;
        input[7] = _alpha1Y;
        input[8] = _beta2X1;
        input[9] = _beta2X2;
        input[10] = _beta2Y1;
        input[11] = _beta2Y2;

        // Pair 3: (vkXFinal, gamma2)
        input[12] = vkXFinal[0];
        input[13] = vkXFinal[1];
        input[14] = _gamma2X1;
        input[15] = _gamma2X2;
        input[16] = _gamma2Y1;
        input[17] = _gamma2Y2;

        // Pair 4: (C, delta2)
        input[18] = proof[6];
        input[19] = proof[7];
        input[20] = _delta2X1;
        input[21] = _delta2X2;
        input[22] = _delta2Y1;
        input[23] = _delta2Y2;

        uint256[1] memory out;
        bool success;
        assembly {
            success := staticcall(gas(), 0x08, input, 768, out, 32)
        }
        return success && out[0] == 1;
    }

    function _isZeroPoint(uint256[2] memory p) internal pure returns (bool) {
        return p[0] == 0 && p[1] == 0;
    }

    function _ecAdd(uint256[2] memory p1, uint256[2] memory p2)
        internal
        view
        returns (bool success, uint256[2] memory result)
    {
        uint256[4] memory input;
        input[0] = p1[0];
        input[1] = p1[1];
        input[2] = p2[0];
        input[3] = p2[1];
        assembly {
            success := staticcall(gas(), 0x06, input, 128, result, 64)
        }
    }

    function _ecMul(uint256[2] memory p, uint256 s) internal view returns (bool success, uint256[2] memory result) {
        uint256[3] memory input;
        input[0] = p[0];
        input[1] = p[1];
        input[2] = s;
        assembly {
            success := staticcall(gas(), 0x07, input, 96, result, 64)
        }
    }
}

/**
 * @title Risc0Groth16VerifyingKey
 * @notice Chave de verificação BN254 Groth16 canônica do RISC Zero 3.1.0 (`risc0-groth16 3.0.6`).
 */
library Risc0Groth16VerifyingKey {
    /// @dev RISC Zero 3.1.0 (`risc0-circuit-recursion 4.1.0`) ALLOWED_CONTROL_ROOT.
    bytes32 internal constant ALLOWED_CONTROL_ROOT = 0xe6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d;

    /// @dev RISC Zero 3.1.0 (`risc0-circuit-recursion 4.1.0`) BN254_IDENTITY_CONTROL_ID.
    bytes32 internal constant BN254_CONTROL_ID = 0xde81d091ba14062acb5023b3b36deee95624e3fd47475cb7ff64aed5f9eac20a;

    /// @dev RISC Zero 3.1.0 `bytes4(Groth16ReceiptVerifierParameters::default().digest())`.
    bytes4 internal constant SELECTOR = 0xe71e6620;

    function verifyingKey() internal pure returns (ArkheZkVerifier.VerifyingKey memory vk) {
        vk.controlRoot = ALLOWED_CONTROL_ROOT;
        vk.bn254ControlId = BN254_CONTROL_ID;
        vk.selector = SELECTOR;
        vk.alpha1 = [
            16428432848801857252194528405604668803277877773566238944394625302971855135431,
            16846502678714586896801519656441059708016666274385668027902869494772365009666
        ];
        vk.beta2 = [
            [
                3182164110458002340215786955198810119980427837186618912744689678939861918171,
                16348171800823588416173124589066524623406261996681292662100840445103873053252
            ],
            [
                4920802715848186258981584729175884379674325733638798907835771393452862684714,
                19687132236965066906216944365591810874384658708175106803089633851114028275753
            ]
        ];
        vk.gamma2 = [
            [
                11559732032986387107991004021392285783925812861821192530917403151452391805634,
                10857046999023057135944570762232829481370756359578518086990519993285655852781
            ],
            [
                4082367875863433681332203403145435568316851327593401208105741076214120093531,
                8495653923123431417604973247489272438418190587263600148770280649306958101930
            ]
        ];
        vk.delta2 = [
            [
                15616655295497688016920922285786248029410410634174255119755032442279507261612,
                15776672394616990683767400715354533957990327248900631669473166016258279232588
            ],
            [
                15603769682755083227316504195454390494226357053638046843688553601570183264395,
                6666730711543397578682474175129345128534747409410156889826997147291122518312
            ]
        ];
        vk.ic0 = [
            18663918579753010382002747204100316475180663666125247285366810668134508578264,
            17189072794432247265173990289507014998311702955803346313941168113828133843434
        ];
        vk.ic1 = [
            10995657406716404592042449088731908804822551193011116024160605390904112699922,
            16840054500543522560166231854936072122401577171365452702445604851845250658027
        ];
        vk.ic2 = [
            17223746139751910493708334502747005647365937123243899090309734281916083451762,
            4092210736358501801028887881307062309243791997444282548134854129284894411044
        ];
        vk.ic3 = [
            3765213192101990618643617040373059738050185238026301923348610794767426428033,
            12210223264334159465299028585581460715942724522871187397965100355295734194591
        ];
        vk.ic4 = [
            10211980968769599651826920300372241897389214017084266564307091587192484525770,
            6627619408770540710319105693121261544533216204749218194792386277379533604252
        ];
        vk.ic5 = [
            13454640350766589059799184485082639692652215534373479852236969801352010275184,
            8731676129773990833613417922371950977268622282768299686490610454524284784606
        ];
    }
}
