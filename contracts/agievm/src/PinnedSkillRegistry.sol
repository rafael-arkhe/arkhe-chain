// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PinnedSkillRegistry
/// @notice Registro on-chain fail-closed de hashes SHA-256 de skills pinados e revogados (Integração Arkhe–Juno 9, especificação v1.3).
/// @dev O `skill-registry` do Juno é permissionless e segue o modelo first-publisher owns the name;
///      por isso este contrato NÃO consulta o `skill-registry` do Juno em tempo de execução e armazena
///      exclusivamente pins e revogações aprovados por governança (`onlyGovernance`, DAO/multisig),
///      além de um fallback emergencial fail-closed de revogação (`emergencyRevokeSkill`, `onlyRelayer`)
///      caso a governança esteja indisponível, com restauração posterior via `pinSkill` por governança.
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

    // Conversões seguras para bytes32: todos os literais ASCII têm comprimento <= 32 bytes.
    // forge-lint: disable-next-line(unsafe-typecast)
    bytes32 public constant REASON_APPROVED = bytes32("APPROVED");
    // forge-lint: disable-next-line(unsafe-typecast)
    bytes32 public constant REASON_REJECTED_UNPINNED_SKILL = bytes32("REJECTED_UNPINNED_SKILL");
    // forge-lint: disable-next-line(unsafe-typecast)
    bytes32 public constant REASON_REJECTED_REVOKED_SKILL = bytes32("REJECTED_REVOKED_SKILL");
    // forge-lint: disable-next-line(unsafe-typecast)
    bytes32 public constant REASON_REJECTED_SKILL_HASH_MISMATCH =
        bytes32("REJECTED_SKILL_HASH_MISMATCH");

    /// @notice Emitido quando governança pina um hash SHA-256 de skill para um dApp.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param skillHash Resumo SHA-256 imutável do conteúdo do skill aprovado.
    /// @param version Versão monotônica ou semântica associada ao skill aprovado.
    event SkillPinned(bytes32 indexed dappKey, bytes32 skillHash, uint256 version);

    /// @notice Emitido quando o skill atualmente pinado de um dApp é revogado (por governança ou em emergência pelo relayer).
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param reasonHash Hash do motivo/política que fundamentou a revogação.
    /// @param revokedAt Carimbo de tempo (`block.timestamp`) em que a revogação foi registrada.
    /// @param emergency `true` se a revogação foi acionada via `emergencyRevokeSkill` (`onlyRelayer`); `false` para `revokeSkill` (`onlyGovernance`).
    event SkillRevoked(
        bytes32 indexed dappKey, bytes32 reasonHash, uint256 revokedAt, bool emergency
    );

    /// @notice Endereço do relayer off-chain autorizado exclusivamente ao fallback `emergencyRevokeSkill` (NÃO pode executar `pinSkill` nem `revokeSkill`).
    address public immutable relayer;

    /// @notice Endereço de governança (DAO/multisig) autorizado a executar `pinSkill` e `revokeSkill`.
    address public immutable governance;

    /// @notice Mapeamento `keccak256(bytes(dappName)) => SkillRecord` com estado e metadados de pin/revogação.
    mapping(bytes32 => SkillRecord) public records;

    /// @notice Prazo de revisão de governança (`block.timestamp + 48 hours`) definido em `emergencyRevokeSkill`, indexado por `dappKey`.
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
    /// @dev Reverte com `"ALREADY_PINNED"` se o dApp já estiver no estado `SkillState.PINNED`.
    ///      Ao pinar a partir de `UNPINNED` ou `REVOKED` (inclusive após revogação emergencial),
    ///      limpa metadados anteriores de revogação e zera `emergencyRevokeDeadline[dappKey]`.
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

    /// @notice Revoga explicitamente o skill atualmente pinado de um dApp; restrito a `onlyGovernance`.
    /// @dev Reverte com `"NOT_PINNED"` se o dApp não estiver atualmente no estado `SkillState.PINNED`.
    /// @param dappName Nome não vazio do dApp.
    /// @param reasonHash Hash do motivo/política que fundamentou a revogação.
    function revokeSkill(string calldata dappName, bytes32 reasonHash) external onlyGovernance {
        if (bytes(dappName).length == 0) revert EmptyDappName();

        bytes32 dappKey = keccak256(bytes(dappName));
        SkillRecord storage record = records[dappKey];
        require(record.state == SkillState.PINNED, "NOT_PINNED");

        uint256 revokedAt = block.timestamp;
        record.state = SkillState.REVOKED;
        record.reasonHash = reasonHash;
        record.revokedAt = revokedAt;
        record.emergency = false;
        emergencyRevokeDeadline[dappKey] = 0;

        emit SkillRevoked(dappKey, reasonHash, revokedAt, false);
    }

    /// @notice Fallback emergencial fail-closed para revogar imediatamente um skill pinado caso a governança esteja indisponível; restrito a `onlyRelayer`.
    /// @dev Reverte com `"NOT_PINNED"` se o dApp não estiver atualmente no estado `SkillState.PINNED`.
    ///      Define `record.emergency = true` e `emergencyRevokeDeadline[dappKey] = block.timestamp + 48 hours`.
    ///      A governança pode restaurar o dApp posteriormente via `pinSkill`.
    /// @param dappName Nome não vazio do dApp.
    /// @param reasonHash Hash do motivo/incidente que fundamentou a revogação emergencial.
    function emergencyRevokeSkill(string calldata dappName, bytes32 reasonHash)
        external
        onlyRelayer
    {
        if (bytes(dappName).length == 0) revert EmptyDappName();

        bytes32 dappKey = keccak256(bytes(dappName));
        SkillRecord storage record = records[dappKey];
        require(record.state == SkillState.PINNED, "NOT_PINNED");

        uint256 revokedAt = block.timestamp;
        record.state = SkillState.REVOKED;
        record.reasonHash = reasonHash;
        record.revokedAt = revokedAt;
        record.emergency = true;
        emergencyRevokeDeadline[dappKey] = revokedAt + 48 hours;

        emit SkillRevoked(dappKey, reasonHash, revokedAt, true);
    }

    /// @notice Verifica em modo fail-closed o estado do skill de `dappName` e a correspondência de `skillHash`.
    /// @dev Avalia `UNPINNED` e `REVOKED` antes da comparação de `skillHash`, retornando o código exato:
    ///      `bytes32("REJECTED_UNPINNED_SKILL")`, `bytes32("REJECTED_REVOKED_SKILL")`,
    ///      `bytes32("REJECTED_SKILL_HASH_MISMATCH")` ou `bytes32("APPROVED")`.
    /// @param dappName Nome do dApp.
    /// @param skillHash Resumo SHA-256 do skill apresentado pela ação.
    /// @return reasonCode Código canônico de decisão em `bytes32`.
    function verifySkill(string calldata dappName, bytes32 skillHash)
        external
        view
        returns (bytes32 reasonCode)
    {
        if (bytes(dappName).length == 0) {
            return REASON_REJECTED_UNPINNED_SKILL;
        }

        bytes32 dappKey = keccak256(bytes(dappName));
        SkillRecord storage record = records[dappKey];

        if (record.state == SkillState.UNPINNED) {
            return REASON_REJECTED_UNPINNED_SKILL;
        }
        if (record.state == SkillState.REVOKED) {
            return REASON_REJECTED_REVOKED_SKILL;
        }
        if (skillHash == bytes32(0) || record.skillHash != skillHash) {
            return REASON_REJECTED_SKILL_HASH_MISMATCH;
        }
        return REASON_APPROVED;
    }
}
