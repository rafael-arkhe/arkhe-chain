// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title IGuardianHierarchy
/// @notice Interface canônica da camada L7 de governança hierárquica de contenção on-chain.
/// @dev Define papéis tipados de Guardian AIs (`ALPHA`, `BETA`, `GAMMA`), quórum 2-de-3 do
///      `Warden Triumvirate` para ações de recuperação e a máquina de estados ternária `HOLD`.
interface IGuardianHierarchy {
    /// @notice Papéis tipados na hierarquia de contenção L7.
    enum GuardianRole {
        NONE,
        ALPHA,
        BETA,
        GAMMA,
        WARDEN
    }

    /// @notice Domínios explícitos de contenção L7 atribuídos aos Guardian AIs (`ALPHA`, `BETA`, `GAMMA`) e `WARDEN`.
    enum ContainmentDomain {
        EXECUTION_AND_MODEL,
        PROPOSAL_AND_ATTENDANT,
        CONSENT_COMPLIANCE
    }

    /// @notice Estados do ciclo de vida `HOLD` de uma proposta no plano de segurança.
    enum ProposalHoldState {
        NONE,
        HELD,
        RELEASED,
        ESCALATED_VETO
    }

    /// @notice Emitido quando um Guardian AI tipado (`ALPHA`, `BETA` ou `GAMMA`) é atualizado.
    event GuardianAiUpdated(GuardianRole indexed role, address indexed previousAccount, address indexed newAccount);

    /// @notice Emitido quando a tripla inicial do `Warden Triumvirate` é configurada.
    event WardenTriumvirateConfigured(address indexed warden1, address indexed warden2, address indexed warden3);

    /// @notice Emitido quando um assento do `Warden Triumvirate` é rotacionado por quórum 2-de-3.
    event WardenRotated(
        uint8 indexed index, address indexed previousWarden, address indexed newWarden, bytes32 actionHash
    );

    /// @notice Emitido quando uma proposta é suspensa em estado `HOLD` (fail-closed imediato).
    event ProposalHoldPlaced(
        bytes32 indexed proposalHash, address indexed actor, GuardianRole role, bytes32 reasonCode
    );

    /// @notice Emitido quando uma proposta em `HOLD` é liberada sob quórum 2-de-3 do `Warden Triumvirate`.
    event ProposalHoldReleased(bytes32 indexed proposalHash, bytes32 indexed actionHash, address indexed executor);

    /// @notice Emitido quando uma proposta em `HOLD` é escalada para `SAFETY_VETO` assinado irreversível.
    event ProposalHoldEscalated(bytes32 indexed proposalHash, bytes32 indexed vetoHash, address indexed warden);

    /// @notice Emitido quando um membro do `Warden Triumvirate` registra aprovação para uma ação de recuperação.
    event TriumvirateApprovalRecorded(
        bytes32 indexed actionHash, address indexed warden, uint8 approvalCount, uint64 expiresAt
    );

    /// @notice Retorna o papel L7 atribuído ao endereço informado (`WARDEN` prevalece sobre Guardian AI).
    function getGuardianRole(address account) external view returns (GuardianRole);

    /// @notice Retorna o endereço atribuído a um papel de Guardian AI (`ALPHA`, `BETA` ou `GAMMA`).
    function getGuardianAi(GuardianRole role) external view returns (address);

    /// @notice Retorna os 3 endereços distintos do `Warden Triumvirate`.
    function getWardenTriumvirate() external view returns (address[3] memory);

    /// @notice Retorna verdadeiro se o endereço pertence ao `Warden Triumvirate`.
    function isWarden(address account) external view returns (bool);

    /// @notice Retorna verdadeiro se o endereço é um Guardian AI tipado ou membro do `Warden Triumvirate`.
    function isGuardianOrWarden(address account) external view returns (bool);

    /// @notice Retorna verdadeiro se o endereço possui autoridade de contenção L7 no `domain` informado.
    function canPerformContainment(address account, ContainmentDomain domain) external view returns (bool);

    /// @notice Retorna o estado `HOLD` atual da proposta consultada.
    function getProposalHoldState(bytes32 proposalHash) external view returns (ProposalHoldState);

    /// @notice Calcula o hash canônico separado por domínio para aprovação de recuperação 2-de-3.
    function computeRecoveryActionHash(bytes32 actionType, bytes32 targetId, uint256 nonce)
        external
        view
        returns (bytes32);

    /// @notice Aciona imediatamente o disjuntor global (fail-closed) por qualquer Guardian AI ou Warden.
    function tripCircuitBreaker() external;

    /// @notice Pausa imediatamente um `modelId` específico (fail-closed) por qualquer Guardian AI ou Warden.
    function pauseModel(bytes32 modelId) external;

    /// @notice Coloca imediatamente uma proposta em estado `HOLD` (fail-closed) por qualquer Guardian AI ou Warden.
    function placeProposalHold(bytes32 proposalHash, bytes32 reasonCode) external;

    /// @notice Registra aprovação de um Warden para um `actionHash` de recuperação (quórum 2-de-3).
    function approveRecoveryAction(bytes32 actionHash) external;

    /// @notice Desarma o disjuntor global após atingir quórum 2-de-3 do `Warden Triumvirate`.
    function disarmCircuitBreaker() external;

    /// @notice Retoma um `modelId` pausado após atingir quórum 2-de-3 do `Warden Triumvirate`.
    function unpauseModel(bytes32 modelId) external;

    /// @notice Libera uma proposta em `HOLD` após atingir quórum 2-de-3 do `Warden Triumvirate`.
    function releaseProposalHold(bytes32 proposalHash) external;

    /// @notice Rotaciona um assento (`0..2`) do `Warden Triumvirate` após atingir quórum 2-de-3.
    function rotateWarden(uint8 index, address newWarden) external;
}
