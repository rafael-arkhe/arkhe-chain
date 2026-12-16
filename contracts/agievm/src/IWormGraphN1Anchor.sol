// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AgiN1GateFacade} from "./AgiN1GateFacade.sol";

/// @title IWormGraphN1Anchor
/// @notice Interface mínima de hook autorizado de ancoragem episódica N1 consumida pelo `AgiN1GateFacade`.
interface IWormGraphN1Anchor {
    /// @notice Ancora um `SealedReceipt` N1 aprovado sob autoridade exclusiva do `AgiN1GateFacade`.
    /// @param receipt Recibo selado aprovado pelo pipeline G1 -> G4 da fachada AGI-N1.
    /// @param chatSeed Semente determinística de encadeamento do episódio na MMR.
    /// @return sequence Sequência monotônica atribuída pelo `WormGraphReceiptAnchor`.
    /// @return parentHash Raiz anterior encadeada na MMR.
    /// @return mmrRoot Nova raiz MMR após ancoragem do recibo.
    function anchorProposalReceipt(AgiN1GateFacade.SealedReceipt calldata receipt, bytes32 chatSeed)
        external
        returns (uint64 sequence, bytes32 parentHash, bytes32 mmrRoot);
}
