// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AgiN1GateFacade} from "./AgiN1GateFacade.sol";

/// @title IWormGraphReceiptAnchor
/// @notice Interface canônica do acumulador episódico append-only de recibos on-chain (`WormGraphReceiptAnchor`).
/// @dev Formaliza a invariante append-only de encadeamento por `parentHash == latestReceiptHash`,
///      rejeição de `receiptHash == bytes32(0)` com `InvalidReceiptHash()` e rejeição de qualquer
///      tentativa de re-ancoragem ou bifurcação com `DuplicateReceipt()`, preservando integralmente
///      `sequence`, `latestReceiptHash`, `mmrRoot` e os recibos previamente ancorados.
interface IWormGraphReceiptAnchor {
    struct AnchoredReceipt {
        bytes32 receiptHash;
        bytes32 parentHash;
        bytes32 modelId;
        bytes32 chatSeed;
        uint64 sequence;
        bytes32 mmrRoot;
    }

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed parentHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        uint64 sequence,
        bytes32 mmrRoot
    );

    /// @notice Sequência monotônica atual do acumulador append-only de recibos.
    function sequence() external view returns (uint64);

    /// @notice Hash do último recibo ancorado, usado como `parentHash` do próximo recibo.
    function latestReceiptHash() external view returns (bytes32);

    /// @notice Raiz MMR determinística atual dos recibos ancorados.
    function mmrRoot() external view returns (bytes32);

    /// @notice Mapeia um `receiptHash` para sua sequência 1-based (`0` se não ancorado).
    function sequenceByReceiptHash(bytes32 receiptHash) external view returns (uint64);

    /// @notice Ancora um recibo de execução aprovado sob autoridade exclusiva do `actionGate`.
    /// @dev Reverte com `InvalidReceiptHash()` para `receiptHash == bytes32(0)` e com
    ///      `DuplicateReceipt()` caso `receiptHash` já tenha sido ancorado, preservando
    ///      `sequence`, `latestReceiptHash`, a cadeia `parentHash` e `mmrRoot`.
    /// @param receiptHash Hash canônico não-nulo do recibo aprovado.
    /// @param modelId Identificador do modelo vinculado à execução.
    /// @param chatSeed Semente determinística de replay do episódio.
    /// @return seq Nova sequência monotônica (`sequence` anterior + 1).
    /// @return parentHash Hash do recibo imediatamente anterior (`latestReceiptHash` anterior).
    /// @return newMmrRoot Nova raiz MMR após inclusão da folha `receiptHash`.
    function anchorReceipt(bytes32 receiptHash, bytes32 modelId, bytes32 chatSeed)
        external
        returns (uint64 seq, bytes32 parentHash, bytes32 newMmrRoot);

    /// @notice Retorna o recibo ancorado imutável para uma sequência específica.
    function getReceipt(uint64 seq) external view returns (AnchoredReceipt memory);
}

/// @title IWormGraphN1Anchor
/// @notice Interface mínima de hook autorizado de ancoragem episódica N1 consumida pelo `AgiN1GateFacade`.
/// @dev Delega ao `IWormGraphReceiptAnchor` subjacente, herdando a invariante append-only de `parentHash`
///      e a reversão fail-closed com `IWormGraphReceiptAnchor.DuplicateReceipt` / `InvalidReceiptHash`.
interface IWormGraphN1Anchor {
    /// @notice Ancora um `SealedReceipt` N1 aprovado sob autoridade exclusiva do `AgiN1GateFacade`.
    /// @param receipt Recibo selado aprovado pelo pipeline G1 -> G4 da fachada AGI-N1.
    /// @param chatSeed Semente determinística de encadeamento do episódio na MMR.
    /// @return sequence Sequência monotônica atribuída pelo `WormGraphReceiptAnchor`.
    /// @return parentHash Raiz anterior encadeada (`latestReceiptHash` anterior) na cadeia append-only.
    /// @return mmrRoot Nova raiz MMR após ancoragem do recibo.
    function anchorProposalReceipt(AgiN1GateFacade.SealedReceipt calldata receipt, bytes32 chatSeed)
        external
        returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot);
}
