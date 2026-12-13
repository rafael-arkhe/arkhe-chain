// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.20;

import {IZkVerifier} from "./IZkVerifier.sol";

/**
 * @title ArkheZkVerifier
 * @notice Shared BN254 Groth16 SNARK verifier for canonical RISC Zero (`3.x`) seals,
 *         with governance-controlled versioned program verification keys (`imageId`s).
 *
 * @dev Canonical RISC Zero BN254 Groth16 seal format (260 bytes):
 *      - `proofBytes[0:4]`: 4-byte verifier parameters selector (`SELECTOR`)
 *      - `proofBytes[4:260]`: 256-byte BN254 Groth16 proof `(A.x, A.y, B.x1, B.x2, B.y1, B.y2, C.x, C.y)`
 *
 *      Public inputs layout (5 BN254 scalar field elements, matching `risc0-groth16` 3.0.6 / `risc0-zkvm` 3.1.0):
 *      - input[0], input[1]: splitDigest(CONTROL_ROOT)
 *      - input[2], input[3]: splitDigest(ReceiptClaim::ok(programVKey, sha256(publicValues)).digest())
 *      - input[4]: uint256(BN254_CONTROL_ID)
 *
 *      Pairing check via EVM BN254 precompiles (0x06 ecAdd, 0x07 ecMul, 0x08 ecPairing):
 *        e(-A, B) * e(alpha, beta) * e(vk_x, gamma) * e(C, delta) == 1
 */
contract ArkheZkVerifier is IZkVerifier {
    /// @dev BN254 base field prime p.
    uint256 public constant PRIME_Q =
        21888242871839275222246405745257275088696311157297823662689037894645226208583;

    /// @dev BN254 scalar field order r.
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;

    /// @dev Canonical RISC Zero Groth16 seal length: 4-byte selector + 256-byte Groth16 proof.
    uint256 public constant GROTH16_SEAL_LENGTH = 260;

    /// @dev RISC Zero v3.1.0 (`risc0-zkvm` 3.1.0 / `risc0-circuit-recursion` 4.1.0) production
    ///      control IDs (selector `0xe71e6620`).
    bytes32 public constant RISC0_V3_1_CONTROL_ROOT =
        0xe6feef13db7aed4a731c7b0852de1f5c89b137726073f625d05333184d3a551d;
    bytes32 public constant RISC0_V3_1_BN254_CONTROL_ID =
        0x0ac2eaf9d5ae64ffb75c4747fde32456e9ee6db3b32350cb2a0614ba91d081de;

    bytes32 private constant TAG_SYSTEM_STATE = sha256("risc0.SystemState");
    bytes32 private constant TAG_OUTPUT = sha256("risc0.Output");
    bytes32 private constant TAG_RECEIPT_CLAIM = sha256("risc0.ReceiptClaim");
    bytes32 private constant TAG_GROTH16_VK = sha256("risc0_groth16.VerifyingKey");
    bytes32 private constant TAG_GROTH16_VK_IC = sha256("risc0_groth16.VerifyingKey.IC");
    bytes32 private constant TAG_VERIFIER_PARAMS = sha256("risc0.Groth16ReceiptVerifierParameters");

    /// @dev Digest of `SystemState { pc: 0, merkle_root: bytes32(0) }`.
    bytes32 public constant SYSTEM_STATE_ZERO_DIGEST =
        0xa3acc27117418996340b84e5a90f3ef4c49d22c79e44aad822ec9c313e1eb8e2;

    struct VerifyingKey {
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
        bytes32 controlRoot;
        bytes32 bn254ControlId;
    }

    address public governance;

    /// @notice 4-byte RISC Zero Groth16 verifier parameters selector.
    bytes4 public immutable SELECTOR;

    /// @notice Split 128-bit halves of `controlRoot` and byte-reversed `bn254ControlId`.
    bytes16 public immutable CONTROL_ROOT_0;
    bytes16 public immutable CONTROL_ROOT_1;
    bytes32 public immutable BN254_CONTROL_ID;

    // Immutable Groth16 verifying key components for RISC Zero BN254 wrapper circuit.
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
    uint256 private immutable _ic0X;
    uint256 private immutable _ic0Y;
    uint256 private immutable _ic1X;
    uint256 private immutable _ic1Y;
    uint256 private immutable _ic2X;
    uint256 private immutable _ic2Y;
    uint256 private immutable _ic3X;
    uint256 private immutable _ic3Y;
    uint256 private immutable _ic4X;
    uint256 private immutable _ic4Y;
    uint256 private immutable _ic5X;
    uint256 private immutable _ic5Y;

    mapping(bytes32 => bytes32) public override activeVKeys;
    mapping(bytes32 => uint256) public override vkeyVersions;
    mapping(bytes32 => mapping(uint256 => bytes32)) public versionedVKeys;

    error UnauthorizedGovernance();
    error ZeroAddress();
    error InvalidProgramVKey();
    error InvalidVerifyingKey();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event ProgramVKeyRotated(
        bytes32 indexed programId,
        uint256 indexed version,
        bytes32 previousVKey,
        bytes32 newVKey
    );

    modifier onlyGovernance() {
        if (msg.sender != governance) revert UnauthorizedGovernance();
        _;
    }

    constructor(address initialGovernance, VerifyingKey memory vk) {
        if (initialGovernance == address(0)) revert ZeroAddress();
        if (
            vk.alpha1[0] >= PRIME_Q ||
            vk.alpha1[1] >= PRIME_Q ||
            vk.ic0[0] >= PRIME_Q ||
            vk.ic0[1] >= PRIME_Q ||
            vk.ic1[0] >= PRIME_Q ||
            vk.ic1[1] >= PRIME_Q ||
            vk.ic2[0] >= PRIME_Q ||
            vk.ic2[1] >= PRIME_Q ||
            vk.ic3[0] >= PRIME_Q ||
            vk.ic3[1] >= PRIME_Q ||
            vk.ic4[0] >= PRIME_Q ||
            vk.ic4[1] >= PRIME_Q ||
            vk.ic5[0] >= PRIME_Q ||
            vk.ic5[1] >= PRIME_Q ||
            uint256(vk.bn254ControlId) >= SNARK_SCALAR_FIELD
        ) {
            revert InvalidVerifyingKey();
        }

        governance = initialGovernance;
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
        _ic0X = vk.ic0[0];
        _ic0Y = vk.ic0[1];
        _ic1X = vk.ic1[0];
        _ic1Y = vk.ic1[1];
        _ic2X = vk.ic2[0];
        _ic2Y = vk.ic2[1];
        _ic3X = vk.ic3[0];
        _ic3Y = vk.ic3[1];
        _ic4X = vk.ic4[0];
        _ic4Y = vk.ic4[1];
        _ic5X = vk.ic5[0];
        _ic5Y = vk.ic5[1];

        (CONTROL_ROOT_0, CONTROL_ROOT_1) = splitDigest(vk.controlRoot);
        BN254_CONTROL_ID = vk.bn254ControlId;
        SELECTOR = computeSelector(vk);

        emit GovernanceUpdated(address(0), initialGovernance);
    }

    /**
     * @notice Returns the production RISC Zero Groth16 verifying key (`risc0-groth16` 3.0.6)
     *         bound to the supplied `controlRoot` and `bn254ControlId`.
     */
    function productionVerifyingKey(bytes32 controlRoot, bytes32 bn254ControlId)
        public
        pure
        returns (VerifyingKey memory vk)
    {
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
        vk.controlRoot = controlRoot;
        vk.bn254ControlId = bn254ControlId;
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
     * @notice Computes the RISC Zero `ReceiptClaim::ok(imageId, sha256(publicValues))` digest.
     */
    function computeClaimDigest(bytes32 imageId, bytes calldata publicValues)
        public
        pure
        returns (bytes32)
    {
        bytes32 journalDigest = sha256(publicValues);
        bytes32 outputDigest = sha256(
            abi.encodePacked(TAG_OUTPUT, journalDigest, bytes32(0), uint16(2) << 8)
        );
        return sha256(
            abi.encodePacked(
                TAG_RECEIPT_CLAIM,
                bytes32(0),
                imageId,
                SYSTEM_STATE_ZERO_DIGEST,
                outputDigest,
                uint32(0),
                uint32(0),
                uint16(4) << 8
            )
        );
    }

    /**
     * @notice Verifies a canonical 260-byte RISC Zero BN254 Groth16 seal over
     *         `(imageId = programVKey, sha256(publicValues))`.
     */
    function verifyProof(
        bytes32 programVKey,
        bytes calldata publicValues,
        bytes calldata proofBytes
    ) external view override returns (bool) {
        if (programVKey == bytes32(0) || proofBytes.length != GROTH16_SEAL_LENGTH) {
            return false;
        }
        if (bytes4(proofBytes[:4]) != SELECTOR) {
            return false;
        }

        uint256[8] memory proof;
        assembly {
            calldatacopy(proof, add(proofBytes.offset, 4), 256)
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

        bytes32 claimDigest = computeClaimDigest(programVKey, publicValues);
        (bytes16 claim0, bytes16 claim1) = splitDigest(claimDigest);

        uint256[5] memory pubInputs = [
            uint256(uint128(CONTROL_ROOT_0)),
            uint256(uint128(CONTROL_ROOT_1)),
            uint256(uint128(claim0)),
            uint256(uint128(claim1)),
            uint256(BN254_CONTROL_ID)
        ];

        // Compute vk_x = IC[0] + sum_{i=0..4} pubInputs[i] * IC[i + 1]
        uint256[2] memory vkX = [_ic0X, _ic0Y];
        bool ok;
        uint256[2] memory term;

        (ok, term) = _ecMul([_ic1X, _ic1Y], pubInputs[0]);
        if (!ok) return false;
        (ok, vkX) = _ecAdd(vkX, term);
        if (!ok) return false;

        (ok, term) = _ecMul([_ic2X, _ic2Y], pubInputs[1]);
        if (!ok) return false;
        (ok, vkX) = _ecAdd(vkX, term);
        if (!ok) return false;

        (ok, term) = _ecMul([_ic3X, _ic3Y], pubInputs[2]);
        if (!ok) return false;
        (ok, vkX) = _ecAdd(vkX, term);
        if (!ok) return false;

        (ok, term) = _ecMul([_ic4X, _ic4Y], pubInputs[3]);
        if (!ok) return false;
        (ok, vkX) = _ecAdd(vkX, term);
        if (!ok) return false;

        (ok, term) = _ecMul([_ic5X, _ic5Y], pubInputs[4]);
        if (!ok) return false;
        (ok, vkX) = _ecAdd(vkX, term);
        if (!ok) return false;

        // Negate A on BN254 G1: -(x, y) = (x, (PRIME_Q - y) % PRIME_Q)
        uint256 negAy = proof[1] == 0 ? 0 : PRIME_Q - proof[1];

        // Prepare 4-pair input (24 uint256 words = 768 bytes) for precompile 0x08 (ecPairing):
        // (-A, B), (alpha1, beta2), (vkX, gamma2), (C, delta2)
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

        // Pair 3: (vkX, gamma2)
        input[12] = vkX[0];
        input[13] = vkX[1];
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

    function splitDigest(bytes32 digest) public pure returns (bytes16, bytes16) {
        uint256 reversed = reverseByteOrderUint256(uint256(digest));
        return (bytes16(uint128(reversed)), bytes16(uint128(reversed >> 128)));
    }

    function computeSelector(VerifyingKey memory vk) public pure returns (bytes4) {
        bytes32[6] memory icDigests;
        icDigests[0] = sha256(abi.encodePacked(vk.ic0[0], vk.ic0[1]));
        icDigests[1] = sha256(abi.encodePacked(vk.ic1[0], vk.ic1[1]));
        icDigests[2] = sha256(abi.encodePacked(vk.ic2[0], vk.ic2[1]));
        icDigests[3] = sha256(abi.encodePacked(vk.ic3[0], vk.ic3[1]));
        icDigests[4] = sha256(abi.encodePacked(vk.ic4[0], vk.ic4[1]));
        icDigests[5] = sha256(abi.encodePacked(vk.ic5[0], vk.ic5[1]));

        bytes32 icListDigest = bytes32(0);
        for (uint256 i = 6; i > 0; i--) {
            icListDigest = sha256(
                abi.encodePacked(TAG_GROTH16_VK_IC, icDigests[i - 1], icListDigest, uint16(2) << 8)
            );
        }

        bytes32 vkDigest = sha256(
            abi.encodePacked(
                TAG_GROTH16_VK,
                sha256(abi.encodePacked(vk.alpha1[0], vk.alpha1[1])),
                sha256(
                    abi.encodePacked(
                        vk.beta2[0][0],
                        vk.beta2[0][1],
                        vk.beta2[1][0],
                        vk.beta2[1][1]
                    )
                ),
                sha256(
                    abi.encodePacked(
                        vk.gamma2[0][0],
                        vk.gamma2[0][1],
                        vk.gamma2[1][0],
                        vk.gamma2[1][1]
                    )
                ),
                sha256(
                    abi.encodePacked(
                        vk.delta2[0][0],
                        vk.delta2[0][1],
                        vk.delta2[1][0],
                        vk.delta2[1][1]
                    )
                ),
                icListDigest,
                uint16(5) << 8
            )
        );

        return bytes4(
            sha256(
                abi.encodePacked(
                    TAG_VERIFIER_PARAMS,
                    vk.controlRoot,
                    reverseByteOrderUint256(uint256(vk.bn254ControlId)),
                    vkDigest,
                    uint16(3) << 8
                )
            )
        );
    }

    function reverseByteOrderUint256(uint256 input) public pure returns (uint256 v) {
        v = input;
        v = ((v & 0xFF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00) >> 8)
            | ((v & 0x00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF00FF) << 8);
        v = ((v & 0xFFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000) >> 16)
            | ((v & 0x0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF0000FFFF) << 16);
        v = ((v & 0xFFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000) >> 32)
            | ((v & 0x00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF00000000FFFFFFFF) << 32);
        v = ((v & 0xFFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF0000000000000000) >> 64)
            | ((v & 0x0000000000000000FFFFFFFFFFFFFFFF0000000000000000FFFFFFFFFFFFFFFF) << 64);
        v = (v >> 128) | (v << 128);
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

    function _ecMul(uint256[2] memory p, uint256 s)
        internal
        view
        returns (bool success, uint256[2] memory result)
    {
        uint256[3] memory input;
        input[0] = p[0];
        input[1] = p[1];
        input[2] = s;
        assembly {
            success := staticcall(gas(), 0x07, input, 96, result, 64)
        }
    }
}
