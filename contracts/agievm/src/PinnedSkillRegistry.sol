// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PinnedSkillRegistry
/// @notice Registro on-chain fail-closed de hashes SHA-256 de skills pinados e revogados (Integração Arkhe–Juno 9).
/// @dev O `skill-registry` do Juno é permissionless e segue o modelo first-publisher owns the name;
///      por isso este contrato NÃO consulta o `skill-registry` do Juno em tempo de execução e armazena
///      exclusivamente pins e revogações aprovados por governança (DAO/política) pelo `relayer` autorizado.
contract PinnedSkillRegistry {
    error ZeroAddress();
    error UnauthorizedRelayer();
    error EmptyDappName();
    error ZeroSkillHash();
    error SkillAlreadyRevoked();

    struct RevocationRecord {
        bool revoked;
        bytes32 reasonHash;
        uint256 revokedAt;
    }

    /// @notice Emitido quando um hash SHA-256 de skill é pinado ou atualizado para um dApp.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param dappName Nome legível do dApp associado ao skill.
    /// @param skillHash Resumo SHA-256 imutável do conteúdo do skill aprovado.
    /// @param version Versão monotônica ou semântica publicada pelo registro do Juno.
    event SkillPinned(
        bytes32 indexed dappKey, string dappName, bytes32 indexed skillHash, uint256 version
    );

    /// @notice Emitido quando o pin de um dApp é removido, removendo a autorização ativa.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param dappName Nome legível do dApp despinado.
    /// @param previousSkillHash Hash SHA-256 que estava previamente pinado.
    event SkillUnpinned(
        bytes32 indexed dappKey, string dappName, bytes32 indexed previousSkillHash
    );

    /// @notice Emitido quando um hash SHA-256 de skill é explicitamente revogado por governança.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param skillHash Resumo SHA-256 do skill revogado.
    /// @param reasonHash Hash do motivo/política que fundamentou a revogação.
    /// @param revokedAt Carimbo de tempo (`block.timestamp`) em que a revogação foi registrada.
    event SkillRevoked(
        bytes32 indexed dappKey, bytes32 skillHash, bytes32 reasonHash, uint256 revokedAt
    );

    /// @notice Endereço de referência do registro de descoberta de skills no Juno (não consultado em tempo de execução).
    address public immutable junoSkillRegistry;

    /// @notice Endereço do relayer autorizado a sincronizar pins e revogações on-chain.
    address public immutable relayer;

    /// @notice Mapeamento `keccak256(bytes(dappName)) => skillHash` SHA-256 atualmente pinado.
    mapping(bytes32 => bytes32) public pinnedHashes;

    /// @notice Mapeamento `keccak256(bytes(dappName)) => version` correspondente ao pin ativo.
    mapping(bytes32 => uint256) public pinnedVersions;

    /// @notice Mapeamento `dappKey => skillHash => RevocationRecord` de revogações por governança.
    mapping(bytes32 => mapping(bytes32 => RevocationRecord)) public revocations;

    constructor(address junoSkillRegistry_, address relayer_) {
        if (junoSkillRegistry_ == address(0) || relayer_ == address(0)) {
            revert ZeroAddress();
        }
        junoSkillRegistry = junoSkillRegistry_;
        relayer = relayer_;
    }

    modifier onlyRelayer() {
        if (msg.sender != relayer) revert UnauthorizedRelayer();
        _;
    }

    /// @notice Pina um hash SHA-256 de skill para um dApp específico; restrito ao `relayer`.
    /// @dev Recusa re-pinar qualquer par `(dappKey, skillHash)` previamente revogado.
    /// @param dappName Nome não vazio do dApp.
    /// @param skillHash Resumo SHA-256 não nulo do skill auditado.
    /// @param version Número de versão associado ao skill.
    function pinSkill(string calldata dappName, bytes32 skillHash, uint256 version)
        external
        onlyRelayer
    {
        if (bytes(dappName).length == 0) revert EmptyDappName();
        if (skillHash == bytes32(0)) revert ZeroSkillHash();

        bytes32 dappKey = keccak256(bytes(dappName));
        if (revocations[dappKey][skillHash].revoked) revert SkillAlreadyRevoked();

        pinnedHashes[dappKey] = skillHash;
        pinnedVersions[dappKey] = version;

        emit SkillPinned(dappKey, dappName, skillHash, version);
    }

    /// @notice Remove o pin ativo de um dApp; restrito ao `relayer`.
    /// @param dappName Nome não vazio do dApp a ser despinado.
    function unpinSkill(string calldata dappName) external onlyRelayer {
        if (bytes(dappName).length == 0) revert EmptyDappName();

        bytes32 dappKey = keccak256(bytes(dappName));
        bytes32 previousHash = pinnedHashes[dappKey];
        delete pinnedHashes[dappKey];
        delete pinnedVersions[dappKey];

        emit SkillUnpinned(dappKey, dappName, previousHash);
    }

    /// @notice Revoga explicitamente um par `(dappName, skillHash)` com `reasonHash` e `revokedAt`; restrito ao `relayer`.
    /// @dev Se o hash atualmente pinado para `dappKey` coincidir com `skillHash`, limpa o pin ativo.
    /// @param dappName Nome não vazio do dApp.
    /// @param skillHash Resumo SHA-256 não nulo do skill revogado.
    /// @param reasonHash Hash do motivo/política de revogação.
    function revokeSkill(string calldata dappName, bytes32 skillHash, bytes32 reasonHash)
        external
        onlyRelayer
    {
        if (bytes(dappName).length == 0) revert EmptyDappName();
        if (skillHash == bytes32(0)) revert ZeroSkillHash();

        bytes32 dappKey = keccak256(bytes(dappName));
        uint256 revokedAt = block.timestamp;
        revocations[dappKey][skillHash] =
            RevocationRecord({revoked: true, reasonHash: reasonHash, revokedAt: revokedAt});

        if (pinnedHashes[dappKey] == skillHash) {
            delete pinnedHashes[dappKey];
            delete pinnedVersions[dappKey];
        }

        emit SkillRevoked(dappKey, skillHash, reasonHash, revokedAt);
    }

    /// @notice Verifica em modo fail-closed se `skillHash` corresponde exatamente ao pin ativo de `dappName`.
    /// @dev Retorna `false` para `dappName` vazio, `skillHash == bytes32(0)`, skills revogados ou dApps não pinados.
    /// @param dappName Nome do dApp.
    /// @param skillHash Resumo SHA-256 do skill apresentado pela ação.
    /// @return Verdadeiro somente quando `skillHash` é não nulo, não revogado e idêntico ao pin armazenado.
    function isPinned(string calldata dappName, bytes32 skillHash) external view returns (bool) {
        if (skillHash == bytes32(0) || bytes(dappName).length == 0) {
            return false;
        }
        bytes32 dappKey = keccak256(bytes(dappName));
        if (revocations[dappKey][skillHash].revoked) {
            return false;
        }
        bytes32 pinned = pinnedHashes[dappKey];
        return pinned != bytes32(0) && pinned == skillHash;
    }

    /// @notice Verifica se o par `(dappName, skillHash)` foi explicitamente revogado por governança.
    /// @param dappName Nome do dApp.
    /// @param skillHash Resumo SHA-256 do skill.
    /// @return Verdadeiro somente quando o par `(dappKey, skillHash)` possui registro de revogação ativo.
    function isRevoked(string calldata dappName, bytes32 skillHash) external view returns (bool) {
        if (skillHash == bytes32(0) || bytes(dappName).length == 0) {
            return false;
        }
        return revocations[keccak256(bytes(dappName))][skillHash].revoked;
    }

    /// @notice Expõe o registro completo de revogação (`revoked`, `reasonHash` e `revokedAt`) para `(dappName, skillHash)`.
    /// @param dappName Nome do dApp.
    /// @param skillHash Resumo SHA-256 do skill.
    /// @return revoked Indica se o skill foi revogado.
    /// @return reasonHash Hash do motivo/política da revogação.
    /// @return revokedAt Carimbo de tempo (`block.timestamp`) em que a revogação ocorreu.
    function getRevocation(string calldata dappName, bytes32 skillHash)
        external
        view
        returns (bool revoked, bytes32 reasonHash, uint256 revokedAt)
    {
        if (skillHash == bytes32(0) || bytes(dappName).length == 0) {
            return (false, bytes32(0), 0);
        }
        RevocationRecord storage record = revocations[keccak256(bytes(dappName))][skillHash];
        return (record.revoked, record.reasonHash, record.revokedAt);
    }
}
