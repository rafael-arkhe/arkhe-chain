// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IFleetOodDemotionHook
/// @notice Interface canônica para reporte de desvio OOD da frota L10 e rebaixamento gradual (estágios 0 a 4).
/// @dev Acoplada ao `AegisPolicyRegistry` para acionar contenção gradual determinística e auditável
///      quando o quórum de instâncias distintas atingir `oodDemotionQuorum` na mesma janela de época.
interface IFleetOodDemotionHook {
    /// @notice Emitido quando um reporte OOD deduplicado de uma instância da frota é registrado na época.
    event FleetOodReportRecorded(
        bytes32 indexed policyId,
        bytes32 indexed instanceId,
        uint64 indexed epoch,
        bytes32 oodEvidenceDigest,
        uint256 distinctInstances
    );

    /// @notice Emitido quando o quórum de instâncias OOD dispara rebaixamento gradual automático da política.
    event FleetOodDemotionTriggered(
        bytes32 indexed policyId, uint8 previousStage, uint8 newStage, uint256 distinctInstances, bytes32 evidenceDigest
    );

    /// @notice Registra evidência de desvio OOD reportada por uma instância da frota L10 na janela de época.
    /// @param policyId Identificador canônico da política AEGIS afetada.
    /// @param instanceId Identificador único da instância da frota (deduplicado por política e época).
    /// @param oodEvidenceDigest Digest criptográfico imutável do pacote de evidência OOD.
    /// @param epoch Janela de época em que o desvio OOD foi observado.
    function reportFleetOodShift(bytes32 policyId, bytes32 instanceId, bytes32 oodEvidenceDigest, uint64 epoch) external;

    /// @notice Retorna o estágio atual da resposta gradual (0 = NOMINAL .. 4 = HALT) para a política.
    function getPolicyStage(bytes32 policyId) external view returns (uint8);

    /// @notice Retorna o limiar mínimo de instâncias distintas exigido para acionar rebaixamento OOD.
    function oodDemotionQuorum() external view returns (uint256);

    /// @notice Retorna a quantidade de instâncias distintas que reportaram OOD para `(policyId, epoch)`.
    function getOodReportCount(bytes32 policyId, uint64 epoch) external view returns (uint256);

    /// @notice Indica se `instanceId` já registrou reporte OOD para `(policyId, epoch)`.
    function hasReportedOodInEpoch(bytes32 policyId, uint64 epoch, bytes32 instanceId) external view returns (bool);
}
