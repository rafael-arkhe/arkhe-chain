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
    error CheckpointSubmitterAlreadySet();
    error InvalidReceiptHash();
    error DuplicateReceipt();
    error InvalidCheckpoint();
    error ConflictingCheckpoint();

    struct AnchoredReceipt {
        bytes32 receiptHash;
        bytes32 parentHash;
        bytes32 modelId;
        bytes32 chatSeed;
        uint64 sequence;
        bytes32 mmrRoot;
    }

    /// @notice Registro imutável de checkpoint MMR ancorado pelo `checkpointSubmitter`.
    /// @dev Mantém exatamente 8 campos estáticos (256 bytes em ABI) compatíveis com
    ///      `decode_checkpoint_record` em `evidence/arkhe-wormgraph/src/evm_anchor.rs`.
    struct CheckpointRecord {
        uint64 leafCount;
        uint64 mmrSize;
        bytes32 mmrRoot;
        bytes32 profileDigest;
        bytes32 coveredUpTo;
        bytes32 actionGateReceiptHash;
        uint64 anchoredAt;
        address submitter;
    }

    event ActionGateBound(address indexed actionGate);
    event CheckpointSubmitterBound(address indexed checkpointSubmitter);

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed parentHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint64 sequence,
        bytes32 mmrRoot
    );

    event CheckpointAnchored(
        bytes32 indexed tenantIdHash,
        bytes32 indexed streamIdHash,
        uint64 indexed leafCount,
        uint64 mmrSize,
        bytes32 mmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpTo,
        bytes32 actionGateReceiptHash,
        uint64 anchoredAt,
        address submitter
    );

    address public immutable deployer;
    address public actionGate;
    address public checkpointSubmitter;
    uint64 public sequence;
    bytes32 public latestReceiptHash;
    bytes32 public mmrRoot;
    uint8 public maxPeakHeight;

    mapping(uint8 => bytes32) public peaks;
    mapping(uint64 => AnchoredReceipt) private _receiptsBySequence;
    mapping(bytes32 => uint64) public sequenceByReceiptHash;
    mapping(bytes32 => CheckpointRecord) private _checkpoints;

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

    /// @notice Vincula o endereço `checkpointSubmitter` autorizado uma única vez; restrito ao deployer.
    function setCheckpointSubmitter(address checkpointSubmitter_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (checkpointSubmitter_ == address(0)) revert ZeroAddress();
        if (checkpointSubmitter != address(0)) revert CheckpointSubmitterAlreadySet();

        checkpointSubmitter = checkpointSubmitter_;
        emit CheckpointSubmitterBound(checkpointSubmitter_);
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

    /// @notice Ancora um checkpoint MMR do WormGraph exclusivamente a partir do `checkpointSubmitter`.
    /// @dev Reenvios idênticos são idempotentes sem emitir evento; conflitos para a mesma chave
    ///      `(tenantIdHash, streamIdHash, leafCount)` revertem com `ConflictingCheckpoint`.
    function anchorCheckpoint(
        bytes32 tenantIdHash,
        bytes32 streamIdHash,
        uint64 leafCount,
        uint64 mmrSize,
        bytes32 checkpointMmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpTo,
        bytes32 actionGateReceiptHash
    ) external {
        if (msg.sender != checkpointSubmitter || checkpointSubmitter == address(0)) {
            revert Unauthorized();
        }
        if (
            leafCount == 0 || mmrSize < leafCount || checkpointMmrRoot == bytes32(0)
                || profileDigest == bytes32(0) || coveredUpTo == bytes32(0)
        ) {
            revert InvalidCheckpoint();
        }

        bytes32 key = keccak256(abi.encode(tenantIdHash, streamIdHash, leafCount));
        CheckpointRecord storage existing = _checkpoints[key];
        if (existing.leafCount != 0) {
            if (
                existing.mmrSize == mmrSize && existing.mmrRoot == checkpointMmrRoot
                    && existing.profileDigest == profileDigest
                    && existing.coveredUpTo == coveredUpTo
                    && existing.actionGateReceiptHash == actionGateReceiptHash
            ) {
                return;
            }
            revert ConflictingCheckpoint();
        }

        // Conversão para uint64 segura porque block.timestamp cabe em uint64 por ~584 bilhões de anos.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 anchoredAt = uint64(block.timestamp);
        _checkpoints[key] = CheckpointRecord({
            leafCount: leafCount,
            mmrSize: mmrSize,
            mmrRoot: checkpointMmrRoot,
            profileDigest: profileDigest,
            coveredUpTo: coveredUpTo,
            actionGateReceiptHash: actionGateReceiptHash,
            anchoredAt: anchoredAt,
            submitter: msg.sender
        });

        emit CheckpointAnchored(
            tenantIdHash,
            streamIdHash,
            leafCount,
            mmrSize,
            checkpointMmrRoot,
            profileDigest,
            coveredUpTo,
            actionGateReceiptHash,
            anchoredAt,
            msg.sender
        );
    }

    /// @notice Retorna o checkpoint ancorado para `(tenantIdHash, streamIdHash, leafCount)`.
    function getCheckpoint(bytes32 tenantIdHash, bytes32 streamIdHash, uint64 leafCount)
        external
        view
        returns (CheckpointRecord memory)
    {
        return _checkpoints[keccak256(abi.encode(tenantIdHash, streamIdHash, leafCount))];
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
