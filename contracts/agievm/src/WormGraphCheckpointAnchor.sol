// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title WormGraphCheckpointAnchor
/// @notice Contrato dedicado de ancoragem de checkpoints MMR multilocatário (`AKG-MMR-v2`) do WormGraph.
/// @dev Separado de `WormGraphReceiptAnchor` (exclusivo para recibos por ação do `ActionGate`).
///      Impõe controle de acesso por submissor autorizado e monotonicidade estrita de `leafCount`
///      por fluxo `(tenantHash, streamHash)`, expondo a tupla estática de 8 palavras (256 bytes)
///      esperada por `evidence/arkhe-wormgraph/src/evm_anchor.rs`.
contract WormGraphCheckpointAnchor {
    error Unauthorized();
    error ZeroAddress();
    error InvalidStreamKey();
    error InvalidCheckpointMetrics();
    error InvalidCheckpointDigest();
    error NonMonotonicLeafCount(uint64 currentLeafCount, uint64 providedLeafCount);
    error ConflictingCheckpoint(bytes32 tenantHash, bytes32 streamHash, uint64 leafCount);

    /// @notice Registro imutável de checkpoint MMR (8 palavras estáticas / 256 bytes na ABI).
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

    event AuthorizedSubmitterUpdated(address indexed submitter, bool authorized);

    event CheckpointAnchored(
        bytes32 indexed tenantHash,
        bytes32 indexed streamHash,
        uint64 indexed leafCount,
        uint64 mmrSize,
        bytes32 mmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpTo,
        bytes32 actionGateReceiptHash,
        uint64 anchoredAt,
        address submitter
    );

    address public immutable owner;

    mapping(address => bool) public authorizedSubmitters;
    mapping(bytes32 => uint64) public latestLeafCount;
    mapping(bytes32 => CheckpointRecord) private _checkpoints;

    constructor(address initialSubmitter_) {
        owner = msg.sender;
        authorizedSubmitters[msg.sender] = true;
        emit AuthorizedSubmitterUpdated(msg.sender, true);

        if (initialSubmitter_ != address(0) && initialSubmitter_ != msg.sender) {
            authorizedSubmitters[initialSubmitter_] = true;
            emit AuthorizedSubmitterUpdated(initialSubmitter_, true);
        }
    }

    /// @notice Concede ou revoga permissão de submissão de checkpoints; restrito ao proprietário.
    function setAuthorizedSubmitter(address submitter, bool authorized) external {
        if (msg.sender != owner) revert Unauthorized();
        if (submitter == address(0)) revert ZeroAddress();

        authorizedSubmitters[submitter] = authorized;
        emit AuthorizedSubmitterUpdated(submitter, authorized);
    }

    /// @notice Ancora um checkpoint MMR monotônico para `(tenantHash, streamHash)`.
    /// @dev Rejeita chamadores não autorizados, `leafCount` regressivo e reenvios conflitantes.
    ///      Reenvios idênticos para o mesmo `(tenantHash, streamHash, leafCount)` são idempotentes
    ///      e retornam `false` sem emitir `CheckpointAnchored`.
    function anchorCheckpoint(
        bytes32 tenantHash,
        bytes32 streamHash,
        uint64 leafCount,
        uint64 mmrSize,
        bytes32 mmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpTo,
        bytes32 actionGateReceiptHash
    ) external returns (bool newlyAnchored) {
        if (!authorizedSubmitters[msg.sender]) {
            revert Unauthorized();
        }
        if (tenantHash == bytes32(0) || streamHash == bytes32(0)) {
            revert InvalidStreamKey();
        }
        if (leafCount == 0 || mmrSize == 0 || mmrSize < leafCount) {
            revert InvalidCheckpointMetrics();
        }
        if (mmrRoot == bytes32(0) || profileDigest == bytes32(0) || coveredUpTo == bytes32(0)) {
            revert InvalidCheckpointDigest();
        }

        bytes32 streamKey = keccak256(abi.encode(tenantHash, streamHash));
        uint64 currentLatest = latestLeafCount[streamKey];
        if (leafCount < currentLatest) {
            revert NonMonotonicLeafCount(currentLatest, leafCount);
        }

        bytes32 recordKey = keccak256(abi.encode(tenantHash, streamHash, leafCount));
        CheckpointRecord storage existing = _checkpoints[recordKey];
        if (existing.leafCount != 0) {
            if (
                existing.mmrSize == mmrSize && existing.mmrRoot == mmrRoot
                    && existing.profileDigest == profileDigest
                    && existing.coveredUpTo == coveredUpTo
                    && existing.actionGateReceiptHash == actionGateReceiptHash
            ) {
                return false;
            }
            revert ConflictingCheckpoint(tenantHash, streamHash, leafCount);
        }

        // Conversão segura para uint64: timestamps Unix cabem em 64 bits por bilhões de anos.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 anchoredAt = uint64(block.timestamp);
        _checkpoints[recordKey] = CheckpointRecord({
            leafCount: leafCount,
            mmrSize: mmrSize,
            mmrRoot: mmrRoot,
            profileDigest: profileDigest,
            coveredUpTo: coveredUpTo,
            actionGateReceiptHash: actionGateReceiptHash,
            anchoredAt: anchoredAt,
            submitter: msg.sender
        });
        latestLeafCount[streamKey] = leafCount;

        emit CheckpointAnchored(
            tenantHash,
            streamHash,
            leafCount,
            mmrSize,
            mmrRoot,
            profileDigest,
            coveredUpTo,
            actionGateReceiptHash,
            anchoredAt,
            msg.sender
        );
        return true;
    }

    /// @notice Retorna o registro de checkpoint ancorado (tupla estática de 256 bytes) para a chave informada.
    function getCheckpoint(bytes32 tenantHash, bytes32 streamHash, uint64 leafCount)
        external
        view
        returns (CheckpointRecord memory)
    {
        bytes32 recordKey = keccak256(abi.encode(tenantHash, streamHash, leafCount));
        return _checkpoints[recordKey];
    }
}
