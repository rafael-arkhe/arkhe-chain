// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title WormGraphReceiptAnchor
/// @notice Contrato canônico de ancoragem on-chain de raízes AKG-MMR-v2 do arkhe-wormgraph
///         vinculadas aos hashes de recibo emitidos pelo ActionGate.sol.
/// @dev Impõe autorização explícita de submetedores, contagem monotônica de folhas MMR
///      por (tenantIdHash, streamIdHash) e replay idempotente exato sem duplicação de eventos.
contract WormGraphReceiptAnchor {
    /// @notice Registro imutável de um checkpoint AKG-MMR-v2 ancorado on-chain.
    struct CheckpointRecord {
        uint64 leafCount;
        uint64 mmrSize;
        bytes32 mmrRoot;
        bytes32 profileDigest;
        bytes32 coveredUpToHash;
        bytes32 actionGateReceiptHash;
        uint256 anchoredAt;
        address submitter;
    }

    /// @notice Emitido quando uma nova raiz de checkpoint AKG-MMR-v2 é ancorada on-chain.
    event ReceiptAnchored(
        bytes32 indexed streamKey,
        bytes32 indexed mmrRoot,
        bytes32 indexed actionGateReceiptHash,
        uint64 leafCount,
        uint64 mmrSize,
        bytes32 coveredUpToHash,
        bytes32 profileDigest,
        address submitter
    );

    /// @notice Emitido quando a autorização de um submetedor é atualizada pelo deployer.
    event SubmitterUpdated(address indexed submitter, bool authorized);

    error ZeroAddress();
    error UnauthorizedDeployer(address caller);
    error UnauthorizedSubmitter(address caller);
    error InvalidCheckpointParameters();
    error NonMonotonicLeafCount(uint64 provided, uint64 current);
    error ConflictingCheckpointReplay(uint64 leafCount, bytes32 existingRoot, bytes32 providedRoot);

    /// @notice Endereço responsável pela governança de submetedores autorizados.
    address public immutable deployer;

    /// @notice Conjunto de submetedores autorizados a ancorar checkpoints.
    mapping(address => bool) public authorizedSubmitters;

    /// @notice Última contagem monotônica de folhas registrada por streamKey.
    mapping(bytes32 => uint64) public latestLeafCount;

    /// @notice Último checkpoint registrado por streamKey.
    mapping(bytes32 => CheckpointRecord) private _latestCheckpoints;

    /// @notice Histórico imutável de checkpoints por (streamKey, leafCount).
    mapping(bytes32 => mapping(uint64 => CheckpointRecord)) private _checkpointsByLeafCount;

    /// @notice Índice auxiliar de actionGateReceiptHash para a raiz MMR ancorada.
    mapping(bytes32 => bytes32) public receiptToRoot;

    /// @param initialSubmitter Endereço inicial autorizado a submeter checkpoints (além do deployer).
    constructor(address initialSubmitter) {
        if (initialSubmitter == address(0)) {
            revert ZeroAddress();
        }
        deployer = msg.sender;
        authorizedSubmitters[msg.sender] = true;
        emit SubmitterUpdated(msg.sender, true);
        if (initialSubmitter != msg.sender) {
            authorizedSubmitters[initialSubmitter] = true;
            emit SubmitterUpdated(initialSubmitter, true);
        }
    }

    /// @notice Atualiza a autorização de um submetedor. Restrito ao deployer.
    function setSubmitter(address submitter, bool authorized) external {
        if (msg.sender != deployer) {
            revert UnauthorizedDeployer(msg.sender);
        }
        if (submitter == address(0)) {
            revert ZeroAddress();
        }
        authorizedSubmitters[submitter] = authorized;
        emit SubmitterUpdated(submitter, authorized);
    }

    /// @notice Calcula a chave canônica de fluxo a partir dos hashes de tenant e stream.
    function computeStreamKey(bytes32 tenantIdHash, bytes32 streamIdHash) public pure returns (bytes32) {
        return keccak256(abi.encode(tenantIdHash, streamIdHash));
    }

    /// @notice Ancora uma nova raiz de checkpoint AKG-MMR-v2 com validação monotônica de leafCount.
    /// @dev Replay exato para o leafCount atual retorna `false` sem emitir novo evento.
    ///      Qualquer divergência de campos para o mesmo leafCount ou regressão de leafCount reverte.
    function anchorCheckpoint(
        bytes32 tenantIdHash,
        bytes32 streamIdHash,
        uint64 leafCount,
        uint64 mmrSize,
        bytes32 mmrRoot,
        bytes32 profileDigest,
        bytes32 coveredUpToHash,
        bytes32 actionGateReceiptHash
    ) external returns (bool newlyAnchored) {
        if (!authorizedSubmitters[msg.sender]) {
            revert UnauthorizedSubmitter(msg.sender);
        }
        if (
            tenantIdHash == bytes32(0) || streamIdHash == bytes32(0) || leafCount == 0 || mmrSize < leafCount
                || mmrRoot == bytes32(0) || profileDigest == bytes32(0) || coveredUpToHash == bytes32(0)
        ) {
            revert InvalidCheckpointParameters();
        }

        bytes32 streamKey = computeStreamKey(tenantIdHash, streamIdHash);
        uint64 currentLeafCount = latestLeafCount[streamKey];

        if (leafCount == currentLeafCount) {
            CheckpointRecord storage existing = _checkpointsByLeafCount[streamKey][leafCount];
            if (
                existing.mmrRoot == mmrRoot && existing.mmrSize == mmrSize && existing.profileDigest == profileDigest
                    && existing.coveredUpToHash == coveredUpToHash
                    && existing.actionGateReceiptHash == actionGateReceiptHash
            ) {
                return false;
            }
            revert ConflictingCheckpointReplay(leafCount, existing.mmrRoot, mmrRoot);
        }

        if (leafCount < currentLeafCount) {
            revert NonMonotonicLeafCount(leafCount, currentLeafCount);
        }

        CheckpointRecord memory record = CheckpointRecord({
            leafCount: leafCount,
            mmrSize: mmrSize,
            mmrRoot: mmrRoot,
            profileDigest: profileDigest,
            coveredUpToHash: coveredUpToHash,
            actionGateReceiptHash: actionGateReceiptHash,
            anchoredAt: block.timestamp,
            submitter: msg.sender
        });

        latestLeafCount[streamKey] = leafCount;
        _latestCheckpoints[streamKey] = record;
        _checkpointsByLeafCount[streamKey][leafCount] = record;

        if (actionGateReceiptHash != bytes32(0)) {
            receiptToRoot[actionGateReceiptHash] = mmrRoot;
        }

        emit ReceiptAnchored(
            streamKey,
            mmrRoot,
            actionGateReceiptHash,
            leafCount,
            mmrSize,
            coveredUpToHash,
            profileDigest,
            msg.sender
        );

        return true;
    }

    /// @notice Retorna o checkpoint ancorado para (tenantIdHash, streamIdHash, leafCount).
    function getCheckpoint(bytes32 tenantIdHash, bytes32 streamIdHash, uint64 leafCount)
        external
        view
        returns (CheckpointRecord memory)
    {
        bytes32 streamKey = computeStreamKey(tenantIdHash, streamIdHash);
        return _checkpointsByLeafCount[streamKey][leafCount];
    }

    /// @notice Retorna o checkpoint mais recente para (tenantIdHash, streamIdHash).
    function getLatestCheckpoint(bytes32 tenantIdHash, bytes32 streamIdHash)
        external
        view
        returns (CheckpointRecord memory)
    {
        bytes32 streamKey = computeStreamKey(tenantIdHash, streamIdHash);
        return _latestCheckpoints[streamKey];
    }

    /// @notice Verifica se a raiz esperada corresponde ao checkpoint ancorado em leafCount.
    function verifyCheckpointRoot(
        bytes32 tenantIdHash,
        bytes32 streamIdHash,
        uint64 leafCount,
        bytes32 expectedRoot
    ) external view returns (bool) {
        if (leafCount == 0 || expectedRoot == bytes32(0)) {
            return false;
        }
        bytes32 streamKey = computeStreamKey(tenantIdHash, streamIdHash);
        CheckpointRecord storage record = _checkpointsByLeafCount[streamKey][leafCount];
        return record.leafCount == leafCount && record.mmrRoot == expectedRoot;
    }
}
