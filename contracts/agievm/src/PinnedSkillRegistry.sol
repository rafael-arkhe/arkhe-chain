// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title PinnedSkillRegistry
/// @notice Registro on-chain fail-closed de hashes SHA-256 de skills pinados (Integração Arkhe–Juno 9).
/// @dev Na arquitetura assimétrica Arkhe–Juno, o Juno realiza a descoberta de skills (`skill-registry`),
///      enquanto o Arkhe impõe execução fail-closed na EVM exigindo que toda ação `TOOL_CALL`
///      referencie um `skillHash` SHA-256 explicitamente pinado neste contrato pelo `relayer` autorizado.
contract PinnedSkillRegistry {
    error ZeroAddress();
    error UnauthorizedRelayer();
    error EmptyDappName();
    error ZeroSkillHash();

    /// @notice Emitido quando um hash SHA-256 de skill é pinado ou atualizado para um dApp.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param dappName Nome legível do dApp associado ao skill.
    /// @param skillHash Resumo SHA-256 imutável do conteúdo do skill aprovado.
    /// @param version Versão monotônica ou semântica publicada pelo registro do Juno.
    event SkillPinned(
        bytes32 indexed dappKey, string dappName, bytes32 indexed skillHash, uint256 version
    );

    /// @notice Emitido quando o pin de um dApp é removido, revogando a autorização de execução.
    /// @param dappKey Identificador canônico `keccak256(bytes(dappName))`.
    /// @param dappName Nome legível do dApp revogado.
    /// @param previousSkillHash Hash SHA-256 que estava previamente pinado.
    event SkillUnpinned(
        bytes32 indexed dappKey, string dappName, bytes32 indexed previousSkillHash
    );

    /// @notice Endereço de referência do registro de descoberta de skills no Juno.
    address public immutable junoSkillRegistry;

    /// @notice Endereço do relayer autorizado a sincronizar pins e revogações on-chain.
    address public immutable relayer;

    /// @notice Mapeamento `keccak256(bytes(dappName)) => skillHash` SHA-256 atualmente pinado.
    mapping(bytes32 => bytes32) public pinnedHashes;

    /// @notice Mapeamento `keccak256(bytes(dappName)) => version` correspondente ao pin ativo.
    mapping(bytes32 => uint256) public pinnedVersions;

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

    /// @notice Verifica em modo fail-closed se `skillHash` corresponde exatamente ao pin ativo de `dappName`.
    /// @dev Retorna `false` para `dappName` vazio, `skillHash == bytes32(0)` ou dApps não pinados.
    /// @param dappName Nome do dApp.
    /// @param skillHash Resumo SHA-256 do skill apresentado pela ação.
    /// @return Verdadeiro somente quando `skillHash` é não nulo e idêntico ao pin armazenado.
    function isPinned(string calldata dappName, bytes32 skillHash) external view returns (bool) {
        if (skillHash == bytes32(0) || bytes(dappName).length == 0) {
            return false;
        }
        bytes32 pinned = pinnedHashes[keccak256(bytes(dappName))];
        return pinned != bytes32(0) && pinned == skillHash;
    }
}
