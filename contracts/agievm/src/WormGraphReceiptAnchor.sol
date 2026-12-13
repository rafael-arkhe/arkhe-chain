// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title WormGraphReceiptAnchor
/// @notice Contrato isolado de ancoragem de memória episódica on-chain (AGIEVM Stage 1).
/// @dev Restringe `anchorReceipt` exclusivamente ao `ActionGate` vinculado, mantendo sequência
///      monotônica, encadeamento por `parentHash` e raiz MMR determinística sem dependências Rust.
contract WormGraphReceiptAnchor {
    error Unauthorized();
    error ZeroAddress();
    error ActionGateAlreadySet();
    error InvalidReceiptHash();
    error DuplicateReceipt();

    struct AnchoredReceipt {
        bytes32 receiptHash;
        bytes32 parentHash;
        bytes32 modelId;
        bytes32 chatSeed;
        uint64 sequence;
        bytes32 mmrRoot;
    }

    event ActionGateBound(address indexed actionGate);

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed parentHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint64 sequence,
        bytes32 mmrRoot
    );

    address public immutable deployer;
    address public actionGate;
    uint64 public sequence;
    bytes32 public latestReceiptHash;
    bytes32 public mmrRoot;
    uint8 public maxPeakHeight;

    mapping(uint8 => bytes32) public peaks;
    mapping(uint64 => AnchoredReceipt) private _receiptsBySequence;
    mapping(bytes32 => uint64) public sequenceByReceiptHash;

    constructor(address actionGate_) {
        deployer = msg.sender;
        if (actionGate_ != address(0)) {
            actionGate = actionGate_;
            emit ActionGateBound(actionGate_);
        }
    }

    /// @notice Vincula o contrato `ActionGate` autorizado uma única vez; restrito ao deployer.
    function setActionGate(address actionGate_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (actionGate_ == address(0)) revert ZeroAddress();
        if (actionGate != address(0)) revert ActionGateAlreadySet();

        actionGate = actionGate_;
        emit ActionGateBound(actionGate_);
    }

    /// @notice Ancora um recibo de execução aprovado exclusivamente a partir do `ActionGate`.
    function anchorReceipt(bytes32 receiptHash, bytes32 modelId, bytes32 chatSeed)
        external
        returns (uint64 seq, bytes32 parentHash, bytes32 newMmrRoot)
    {
        if (msg.sender != actionGate || actionGate == address(0)) {
            revert Unauthorized();
        }
        if (receiptHash == bytes32(0)) {
            revert InvalidReceiptHash();
        }
        if (sequenceByReceiptHash[receiptHash] != 0) {
            revert DuplicateReceipt();
        }

        parentHash = latestReceiptHash;
        uint64 leafIndex = sequence;
        seq = leafIndex + 1;

        newMmrRoot = _appendMmrLeaf(receiptHash, leafIndex);

        sequence = seq;
        latestReceiptHash = receiptHash;
        mmrRoot = newMmrRoot;
        sequenceByReceiptHash[receiptHash] = seq;
        _receiptsBySequence[seq] = AnchoredReceipt({
            receiptHash: receiptHash,
            parentHash: parentHash,
            modelId: modelId,
            chatSeed: chatSeed,
            sequence: seq,
            mmrRoot: newMmrRoot
        });

        emit ReceiptAnchored(receiptHash, parentHash, modelId, chatSeed, seq, newMmrRoot);
    }

    /// @notice Retorna o recibo ancorado para um número de sequência específico.
    function getReceipt(uint64 seq) external view returns (AnchoredReceipt memory) {
        return _receiptsBySequence[seq];
    }

    function _appendMmrLeaf(bytes32 leaf, uint64 leafIndex) private returns (bytes32 root) {
        bytes32 node = leaf;
        uint8 height = 0;
        uint64 idx = leafIndex;

        while ((idx & 1) == 1) {
            bytes32 leftPeak = peaks[height];
            peaks[height] = bytes32(0);
            node = keccak256(abi.encodePacked(leftPeak, node));
            idx >>= 1;
            unchecked {
                ++height;
            }
        }

        peaks[height] = node;
        if (height > maxPeakHeight) {
            maxPeakHeight = height;
        }

        root = bytes32(0);
        uint8 current = maxPeakHeight;
        while (true) {
            bytes32 peak = peaks[current];
            if (peak != bytes32(0)) {
                root = root == bytes32(0) ? peak : keccak256(abi.encodePacked(root, peak));
            }
            if (current == 0) {
                break;
            }
            unchecked {
                --current;
            }
        }
    }
}
