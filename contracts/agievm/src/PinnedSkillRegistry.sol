// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PinnedSkillRegistry
/// @notice Registro on-chain fail-closed de hashes SHA-256 de skills pinados e revogados (Integração Arkhe–Juno 9, v1.2/v1.3).
/// @dev O `skill-registry` do Juno é permissionless e segue o modelo first-publisher owns the name;
///      por isso este contrato NÃO consulta o `skill-registry` do Juno em tempo de execução.
///      Pins e revogações regulares são decisões exclusivas de governança (`onlyGovernance`),
///      enquanto o `relayer` dispõe apenas de `emergencyRevokeSkill` (`onlyRelayer`) como fallback
///      fail-closed imediato com prazo de 48 horas (`emergencyRevokeDeadline`).
contract PinnedSkillRegistry {
    error ZeroAddress();
    error UnauthorizedGovernance();
    error UnauthorizedRelayer();
    error EmptyDappName();
    error ZeroSkillHash();

    enum SkillState {
        UNPINNED,
        PINNED,
        REVOKED
    }

    struct SkillRecord {
        bytes32 skillHash;
        uint256 version;
        SkillState state;
        bytes32 reasonHash;
        uint256 revokedAt;
        bool emergency;
    }

    /// @notice Emitido quando um hash SHA-256 de skill é pinado por governança para um dApp.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param skillHash Resumo SHA-256 imutável do conteúdo do skill aprovado.
    /// @param version Número de versão associado ao skill aprovado.
    event SkillPinned(bytes32 indexed dappKey, bytes32 skillHash, uint256 version);

    /// @notice Emitido quando um skill pinado é revogado por governança ou em modo de emergência pelo relayer.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param reasonHash Hash do motivo/política que fundamentou a revogação.
    /// @param revokedAt Carimbo de tempo (`block.timestamp`) em que a revogação foi registrada.
    /// @param emergency Indica se a revogação foi acionada via fallback de emergência pelo relayer.
    event SkillRevoked(
        bytes32 indexed dappKey, bytes32 reasonHash, uint256 revokedAt, bool emergency
    );

    /// @notice Endereço do relayer autorizado exclusivamente para revogação emergencial (`emergencyRevokeSkill`).
    address public immutable relayer;

    /// @notice Endereço da governança (DAO/multisig) autorizado para `pinSkill` e `revokeSkill`.
    address public immutable governance;

    /// @notice Mapeamento `keccak256(bytes(dappName)) => SkillRecord` com o estado canônico do skill.
    mapping(bytes32 => SkillRecord) public records;

    /// @notice Prazo (`block.timestamp + 48 hours`) registrado em revogações emergenciais para ação da governança.
    mapping(bytes32 => uint256) public emergencyRevokeDeadline;

    constructor(address _relayer, address _governance) {
        if (_relayer == address(0) || _governance == address(0)) {
            revert ZeroAddress();
        }
        relayer = _relayer;
        governance = _governance;
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert UnauthorizedGovernance();
        _;
    }

    modifier onlyRelayer() {
        if (msg.sender != relayer) revert UnauthorizedRelayer();
        _;
    }

    /// @notice Pina um hash SHA-256 de skill para um dApp específico; restrito a `onlyGovernance`.
    /// @dev Reverte com `"ALREADY_PINNED"` caso o dApp já esteja no estado `SkillState.PINNED`.
    ///      Pode restaurar um dApp previamente revogado, limpando `reasonHash`, `revokedAt`,
    ///      `emergency` e `emergencyRevokeDeadline`.
    /// @param dappName Nome não vazio do dApp.
    /// @param skillHash Resumo SHA-256 não nulo do skill auditado.
    /// @param version Número de versão associado ao skill.
    function pinSkill(string calldata dappName, bytes32 skillHash, uint256 version)
        external
        onlyGovernance
    {
        if (bytes(dappName).length == 0) revert EmptyDappName();
        if (skillHash == bytes32(0)) revert ZeroSkillHash();

        bytes32 dappKey = keccak256(bytes(dappName));
        SkillRecord storage record = records[dappKey];
        require(record.state != SkillState.PINNED, "ALREADY_PINNED");

        record.skillHash = skillHash;
        record.version = version;
        record.state = SkillState.PINNED;
        record.reasonHash = bytes32(0);
        record.revokedAt = 0;
        record.emergency = false;
        emergencyRevokeDeadline[dappKey] = 0;

        emit SkillPinned(dappKey, skillHash, version);
    }

    /// @notice Revoga um skill atualmente pinado por decisão de governança; restrito a `onlyGovernance`.
    /// @dev Reverte com `"NOT_PINNED"` caso o dApp não esteja no estado `SkillState.PINNED`.
    /// @param dappName Nome do dApp cujo skill será revogado.
    /// @param reasonHash Hash do motivo/política de revogação.
    function revokeSkill(string calldata dappName, bytes32 reasonHash) external onlyGovernance {
        bytes32 dappKey = keccak256(bytes(dappName));
        SkillRecord storage record = records[dappKey];
        require(record.state == SkillState.PINNED, "NOT_PINNED");

        record.state = SkillState.REVOKED;
        record.reasonHash = reasonHash;
        record.revokedAt = block.timestamp;
        record.emergency = false;
        emergencyRevokeDeadline[dappKey] = 0;

        emit SkillRevoked(dappKey, reasonHash, block.timestamp, false);
    }

    /// @notice Revoga imediatamente um skill pinado em modo fail-closed de emergência; restrito a `onlyRelayer`.
    /// @dev Reverte com `"NOT_PINNED"` caso o dApp não esteja no estado `SkillState.PINNED`.
    ///      Define `emergency = true` e `emergencyRevokeDeadline[dappKey] = block.timestamp + 48 hours`.
    /// @param dappName Nome do dApp cujo skill será revogado emergencialmente.
    /// @param reasonHash Hash do motivo/incidente que motivou a revogação emergencial.
    function emergencyRevokeSkill(string calldata dappName, bytes32 reasonHash)
        external
        onlyRelayer
    {
        bytes32 dappKey = keccak256(bytes(dappName));
        SkillRecord storage record = records[dappKey];
        require(record.state == SkillState.PINNED, "NOT_PINNED");

        record.state = SkillState.REVOKED;
        record.reasonHash = reasonHash;
        record.revokedAt = block.timestamp;
        record.emergency = true;
        emergencyRevokeDeadline[dappKey] = block.timestamp + 48 hours;

        emit SkillRevoked(dappKey, reasonHash, block.timestamp, true);
    }

    /// @notice Verifica em modo fail-closed o estado e o hash SHA-256 do skill de um dApp.
    /// @param dappName Nome do dApp.
    /// @param skillHash Resumo SHA-256 do skill apresentado pela ação.
    /// @return reasonCode Código canônico (`REJECTED_UNPINNED_SKILL`, `REJECTED_REVOKED_SKILL`,
    ///         `REJECTED_SKILL_HASH_MISMATCH` ou `APPROVED`).
    function verifySkill(string calldata dappName, bytes32 skillHash)
        external
        view
        returns (bytes32 reasonCode)
    {
        if (bytes(dappName).length == 0) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return bytes32("REJECTED_UNPINNED_SKILL");
        }
        SkillRecord storage record = records[keccak256(bytes(dappName))];
        if (record.state == SkillState.UNPINNED) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return bytes32("REJECTED_UNPINNED_SKILL");
        }
        if (record.state == SkillState.REVOKED) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return bytes32("REJECTED_REVOKED_SKILL");
        }
        if (skillHash == bytes32(0) || record.skillHash != skillHash) {
            // forge-lint: disable-next-line(unsafe-typecast)
            return bytes32("REJECTED_SKILL_HASH_MISMATCH");
        }
        // forge-lint: disable-next-line(unsafe-typecast)
        return bytes32("APPROVED");
    }
}
