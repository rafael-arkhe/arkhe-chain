// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ReasonCodes} from "./ReasonCodes.sol";

/// @title PinnedSkillRegistry
/// @notice Registro on-chain fail-closed de skills aprovados por governança com revogação emergencial
///         por relayer sujeita a timelock de 48 horas (Integração Arkhe–Juno, Pilar 1).
/// @dev Segue o padrão de `governance` imutável e `onlyGovernance` de `ArkheValidityBridge.sol`.
///      O `skill-registry` do Juno (`juno-1`, `codeId 5145`) é permissionless e não é consultado
///      em tempo de execução; apenas pins e revogações autorizados por governança (ou revogações
///      emergenciais do `relayer` após o timelock de 48 horas) alteram o estado efetivo.
contract PinnedSkillRegistry {
    error ZeroAddress();
    error Unauthorized();
    error ZeroSkillId();
    error ZeroSkillHash();
    error SkillNotPinned();
    error SkillAlreadyRevoked();
    error EmergencyRevokeAlreadyPending();
    error NoPendingEmergencyRevoke();
    error EmergencyRevokeAlreadyEffective();

    enum SkillStatus {
        UNPINNED,
        PINNED,
        REVOKED
    }

    struct SkillRecord {
        bytes32 skillHash;
        SkillStatus status;
        uint256 pinnedAt;
        uint256 revokedAt;
        uint256 emergencyRevokeEffectiveAt;
        bytes32 emergencyRevokeReasonHash;
    }

    /// @notice Atraso obrigatório do timelock para revogação emergencial iniciada pelo relayer (48 horas).
    uint256 public constant EMERGENCY_REVOKE_DELAY = 48 hours;

    /// @notice Endereço imutável de governança autorizado a pinar, revogar, cancelar revogações e atualizar o relayer.
    address public immutable governance;

    /// @notice Endereço configurável do relayer autorizado a iniciar revogação emergencial com timelock de 48 horas.
    address public relayer;

    /// @notice Estado canônico por `skillId`.
    mapping(bytes32 => SkillRecord) public skills;

    event RelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event SkillPinned(bytes32 indexed skillId, bytes32 indexed skillHash, uint256 pinnedAt);
    event SkillRevoked(bytes32 indexed skillId, bytes32 indexed skillHash, uint256 revokedAt);
    event EmergencyRevokeScheduled(
        bytes32 indexed skillId,
        bytes32 indexed skillHash,
        bytes32 reasonHash,
        uint256 effectiveAt
    );
    event EmergencyRevokeCancelled(bytes32 indexed skillId, bytes32 indexed skillHash);

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    modifier onlyRelayer() {
        if (msg.sender != relayer) revert Unauthorized();
        _;
    }

    constructor(address governance_, address relayer_) {
        if (governance_ == address(0) || relayer_ == address(0)) {
            revert ZeroAddress();
        }
        governance = governance_;
        relayer = relayer_;
        emit RelayerUpdated(address(0), relayer_);
    }

    /// @notice Atualiza o endereço do relayer autorizado; restrito à governança.
    function setRelayer(address newRelayer) external onlyGovernance {
        if (newRelayer == address(0)) revert ZeroAddress();
        address previous = relayer;
        relayer = newRelayer;
        emit RelayerUpdated(previous, newRelayer);
    }

    /// @notice Pina ou atualiza o hash canônico de um skill aprovado por governança.
    /// @param skillId Identificador canônico `bytes32` do skill.
    /// @param skillHash Resumo criptográfico canônico do conteúdo do skill.
    function pinSkill(bytes32 skillId, bytes32 skillHash) external onlyGovernance {
        if (skillId == bytes32(0)) revert ZeroSkillId();
        if (skillHash == bytes32(0)) revert ZeroSkillHash();

        skills[skillId] = SkillRecord({
            skillHash: skillHash,
            status: SkillStatus.PINNED,
            pinnedAt: block.timestamp,
            revokedAt: 0,
            emergencyRevokeEffectiveAt: 0,
            emergencyRevokeReasonHash: bytes32(0)
        });

        emit SkillPinned(skillId, skillHash, block.timestamp);
    }

    /// @notice Revoga imediatamente um skill; restrito à governança.
    /// @dev Pode ser invocado tanto sobre um skill ativo quanto durante a janela de 48h de uma revogação emergencial.
    /// @param skillId Identificador canônico `bytes32` do skill.
    function revokeSkill(bytes32 skillId) external onlyGovernance {
        if (skillId == bytes32(0)) revert ZeroSkillId();

        SkillRecord storage record = skills[skillId];
        record.status = SkillStatus.REVOKED;
        record.revokedAt = block.timestamp;
        record.emergencyRevokeEffectiveAt = 0;
        record.emergencyRevokeReasonHash = bytes32(0);

        emit SkillRevoked(skillId, record.skillHash, block.timestamp);
    }

    /// @notice Inicia revogação emergencial de um skill pinado com timelock obrigatório de 48 horas; restrito ao relayer.
    /// @param skillId Identificador canônico `bytes32` do skill.
    /// @param reasonHash Hash do motivo/evidência que fundamenta a revogação emergencial.
    function emergencyRevokeSkill(bytes32 skillId, bytes32 reasonHash) external onlyRelayer {
        if (skillId == bytes32(0)) revert ZeroSkillId();

        SkillRecord storage record = skills[skillId];
        if (record.status == SkillStatus.UNPINNED) revert SkillNotPinned();
        if (record.status == SkillStatus.REVOKED) revert SkillAlreadyRevoked();
        if (record.emergencyRevokeEffectiveAt != 0) {
            if (block.timestamp >= record.emergencyRevokeEffectiveAt) {
                revert SkillAlreadyRevoked();
            }
            revert EmergencyRevokeAlreadyPending();
        }

        uint256 effectiveAt = block.timestamp + EMERGENCY_REVOKE_DELAY;
        record.emergencyRevokeEffectiveAt = effectiveAt;
        record.emergencyRevokeReasonHash = reasonHash;

        emit EmergencyRevokeScheduled(skillId, record.skillHash, reasonHash, effectiveAt);
    }

    /// @notice Cancela uma revogação emergencial pendente antes do prazo de 48 horas; restrito à governança.
    /// @param skillId Identificador canônico `bytes32` do skill.
    function cancelEmergencyRevoke(bytes32 skillId) external onlyGovernance {
        if (skillId == bytes32(0)) revert ZeroSkillId();

        SkillRecord storage record = skills[skillId];
        uint256 effectiveAt = record.emergencyRevokeEffectiveAt;
        if (effectiveAt == 0) revert NoPendingEmergencyRevoke();
        if (block.timestamp >= effectiveAt) revert EmergencyRevokeAlreadyEffective();

        record.emergencyRevokeEffectiveAt = 0;
        record.emergencyRevokeReasonHash = bytes32(0);

        emit EmergencyRevokeCancelled(skillId, record.skillHash);
    }

    /// @notice Verifica em modo fail-closed se `(skillId, skillHash)` está pinado, ativo e íntegro.
    /// @param skillId Identificador canônico `bytes32` do skill.
    /// @param skillHash Hash canônico apresentado pela ação.
    /// @return allowed Verdadeiro somente quando o skill está pinado, não revogado e com hash idêntico.
    /// @return reasonCode `APPROVED`, `REJECTED_UNPINNED_SKILL`, `REJECTED_REVOKED_SKILL` ou `REJECTED_SKILL_HASH_MISMATCH`.
    function verifySkill(bytes32 skillId, bytes32 skillHash)
        external
        view
        returns (bool allowed, bytes32 reasonCode)
    {
        if (skillId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }

        SkillRecord storage record = skills[skillId];
        if (record.status == SkillStatus.UNPINNED) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
        if (record.status == SkillStatus.REVOKED) {
            return (false, ReasonCodes.REJECTED_REVOKED_SKILL);
        }
        if (
            record.emergencyRevokeEffectiveAt != 0
                && block.timestamp >= record.emergencyRevokeEffectiveAt
        ) {
            return (false, ReasonCodes.REJECTED_REVOKED_SKILL);
        }
        if (skillHash == bytes32(0) || record.skillHash != skillHash) {
            return (false, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
