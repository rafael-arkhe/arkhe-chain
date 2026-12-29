// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IGuardianHierarchy} from "./IGuardianHierarchy.sol";

/// @title ISafetyPlane
/// @notice Interface canônica do plano de segurança on-chain do AGIEVM (Stage 0 -> Stage 3, v1.5 + L7).
/// @dev Implementada por SafetyPlane e SafetyPlaneStub; herda `IGuardianHierarchy` para expor
///      `getProposalHoldState`, papéis de Guardian AI (`ALPHA`, `BETA`, `GAMMA`), quórum 2-de-3 do
///      `Warden Triumvirate` e eventos canônicos de `HOLD`.
interface ISafetyPlane is IGuardianHierarchy {
    /// @notice Registro versionado e atômico da época ativa de política no plano de segurança.
    struct AtomicPolicyEpoch {
        uint64 epochId;
        bytes32 policyId;
        uint256 policyVersion;
        bool requireRegisteredClaim;
        bool requireActionScope;
        bytes32 policyBundleHash;
        uint64 activatedAt;
    }

    /// @notice Registro imutável de um `SAFETY_VETO` assinado e irreversível (v1.5).
    struct SignedSafetyVeto {
        bool active;
        bytes32 vetoHash;
        address guardian;
        bytes32 reasonCode;
        bytes32 signatureScheme;
        bytes signature;
        uint64 recordedAt;
    }

    /// @notice Contexto de conformidade M6 (LGPD + Decreto 13.135/2026) avaliado pelo plano de segurança.
    /// @dev `lgpdAnonymizationOpinion` nunca constitui aprovação legal automática.
    struct ComplianceContext {
        bytes32 consentScope;
        bytes32 piiCommitment;
        bytes32 regulatoryTrailHash;
        bool piiExposed;
        bool piiSanitized;
        bool decree13135HumanOversight;
        bool lgpdAnonymizationOpinion;
    }

    /// @notice Contexto estrito vinculado ao ambiente de execução (fail-closed contra entradas OOD ou omissas).
    /// @dev Nenhum campo crítico pode ser omitido ou zerado; qualquer divergência de política, cadeia, escopo,
    ///      signatário, teto de gás ou conformidade resulta em veto determinístico.
    struct StrictSafetyContext {
        bytes32 proposalHash;
        bytes32 modelId;
        bytes32 signerKey;
        bytes32 actionScope;
        bytes32 policyId;
        uint256 policyVersion;
        uint256 chainId;
        uint256 requestedMaxGas;
        bytes32 actionType;
        ComplianceContext compliance;
    }

    /// @notice Emitido quando uma nova época atômica de política é efetivada em transação única.
    event AtomicPolicyEpochCommitted(
        uint64 indexed epochId,
        bytes32 indexed policyId,
        uint256 indexed policyVersion,
        bool requireRegisteredClaim,
        bool requireActionScope,
        bytes32 policyBundleHash,
        uint64 activatedAt
    );

    /// @notice Emitido quando um `SAFETY_VETO` assinado irreversível é gravado on-chain.
    event SignedSafetyVetoRecorded(
        bytes32 indexed proposalHash,
        bytes32 indexed vetoHash,
        address indexed guardian,
        bytes32 reasonCode,
        bytes32 signatureScheme
    );

    /// @notice Efetiva em transação única o próximo registro versionado `AtomicPolicyEpoch`.
    /// @dev Valida monotonicidade estrita de `epochId` e vigência da política sem relaxar vetos ou holds ativos.
    /// @param nextEpoch Próxima época de política a ser ativada atomicamente.
    function commitAtomicPolicyEpoch(AtomicPolicyEpoch calldata nextEpoch) external;

    /// @notice Retorna o snapshot completo da época atômica de política atualmente ativa.
    function currentPolicyEpoch() external view returns (AtomicPolicyEpoch memory);

    /// @notice Avaliação somente leitura para inspeção prévia de política, vetos e pausa.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        external
        view
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação somente leitura impondo também `actionScope` contra `PolicyRecord.actionScope`.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param actionScope Escopo de ação exigido pela proposta (`bytes32(0)` somente quando não estrito).
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId, bytes32 actionScope)
        external
        view
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação transacional única (M1) que valida política Aegis, pausa, vetos, allowlist e teto de taxa.
    /// @dev Deve ser chamada pelo ActionGate antes de qualquer verificador de assinatura ou IChatModel.chat().
    ///      Emite `SafetyVetoRecorded` em caso de rejeição e não muta o orçamento de rate-limit.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param signerKey Chave derivada do esquema e chave pública do signatário.
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Avaliação transacional única (M1) impondo também `actionScope` contra `PolicyRecord.actionScope`.
    /// @dev Deve ser chamada pelo ActionGate antes de qualquer verificador de assinatura ou IChatModel.chat().
    ///      Emite `SafetyVetoRecorded` em caso de rejeição e não muta o orçamento de rate-limit.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param signerKey Chave derivada do esquema e chave pública do signatário.
    /// @param actionScope Escopo de ação exigido pela proposta (`bytes32(0)` somente quando não estrito).
    /// @return allowed Verdadeiro se a ação estiver autorizada pelo plano de segurança.
    /// @return reasonCode Código canônico APPROVED, SAFETY_VETO ou REJECTED_*.
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey, bytes32 actionScope)
        external
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Consome o orçamento de rate-limit da janela atual após autenticação completa no ActionGate.
    /// @dev Deve ser chamada exclusivamente pelo `authorizedGate` configurado (fail-closed com `Unauthorized()`).
    ///      Revalida o teto da janela atual, emite `SafetyVetoRecorded` se esgotado e incrementa o contador apenas
    ///      quando permitido.
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param signerKey Chave derivada do esquema e chave pública do signatário.
    /// @return allowed Verdadeiro se o orçamento pôde ser consumido na janela atual.
    /// @return reasonCode Código canônico APPROVED ou REJECTED_RATE_LIMIT.
    function consumeActionBudget(bytes32 proposalHash, bytes32 modelId, bytes32 signerKey)
        external
        returns (bool allowed, bytes32 reasonCode);

    /// @notice Retorna o teto efetivo de gás (`modelMaxGas[modelId]` ou `defaultMaxGas`) para `IChatModel.chat`.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @return maxGas Teto de gás em unidades de gás EVM (`0` indica sem teto configurado).
    function getEffectiveMaxGas(bytes32 modelId) external view returns (uint256 maxGas);

    /// @notice Registra um `SAFETY_VETO` assinado irreversível para uma proposta específica (append-only).
    /// @param proposalHash Hash canônico da proposta de ação vetada.
    /// @param reasonCode Código de razão do veto (zero assume `ReasonCodes.SAFETY_VETO`).
    /// @param signature Assinatura criptográfica do guardião sobre o digest do veto.
    /// @param pubkey Chave pública ou endereço codificado do guardião signatário.
    /// @param signatureScheme Identificador do esquema de assinatura utilizado.
    /// @return vetoHash Hash canônico separado por domínio que identifica o veto assinado.
    function recordSignedSafetyVeto(
        bytes32 proposalHash,
        bytes32 reasonCode,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (bytes32 vetoHash);

    /// @notice Retorna o registro imutável do `SAFETY_VETO` assinado associado a uma proposta.
    /// @param proposalHash Hash canônico da proposta consultada.
    /// @return Registro `SignedSafetyVeto` contendo `vetoHash`, guardião e metadados do veto.
    function getSignedSafetyVeto(bytes32 proposalHash) external view returns (SignedSafetyVeto memory);

    /// @notice Retorna verdadeiro se um `consentScope` estiver registrado, ativo e não expirado.
    /// @param scope Identificador `bytes32` do escopo de consentimento LGPD.
    function isConsentScopeActive(bytes32 scope) external view returns (bool);

    /// @notice Retorna verdadeiro quando o modo estrito de registro de `consentScope` está habilitado.
    function strictConsentRegistry() external view returns (bool);

    /// @notice Retorna verdadeiro quando o `consentScope` informado está explicitamente proibido para PII.
    /// @param scope Identificador `bytes32` do escopo de consentimento consultado.
    function prohibitedPiiScopes(bytes32 scope) external view returns (bool);

    /// @notice Retorna verdadeiro se o endereço `attendant` estiver autorizado a assinar decisões humanas (`HumanDecision`).
    /// @param attendant Endereço do atendente humano consultado.
    function isAuthorizedAttendant(address attendant) external view returns (bool);

    /// @notice Avalia conformidade M6 (LGPD, guarda de PII bruto, `consentScope` e Decreto 13.135/2026).
    /// @param proposalHash Hash canônico da proposta de ação.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param actionType Tipo de ação canônico submetido pela proposta.
    /// @param payload Carga útil pseudonimizada submetida para guarda anti-PII bruto.
    /// @param compliance Contexto de conformidade M6 anexado à proposta.
    /// @return allowed Verdadeiro se a proposta satisfaz todas as regras de segurança e conformidade.
    /// @return reasonCode Código canônico `APPROVED`, `SAFETY_VETO` ou `REJECTED_*`.
    /// @return vetoReason Razão detalhada do veto quando rejeitada (`bytes32(0)` se aprovada).
    function evaluateCompliance(
        bytes32 proposalHash,
        bytes32 modelId,
        bytes32 actionType,
        bytes calldata payload,
        ComplianceContext calldata compliance
    ) external view returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason);

    /// @notice Avaliação somente leitura sob `StrictSafetyContext` (fail-closed, sem aprovação por omissão).
    /// @param ctx Contexto estrito completo da proposta, política, cadeia, escopo, gás e conformidade.
    /// @param payload Carga útil pseudonimizada submetida para guarda anti-PII bruto.
    /// @return allowed Verdadeiro apenas quando todos os invariantes de segurança e conformidade são satisfeitos.
    /// @return reasonCode Código canônico `APPROVED`, `SAFETY_VETO`, `SAFETY_HOLD` ou `REJECTED_*`.
    /// @return vetoReason Razão detalhada do veto quando rejeitada (`bytes32(0)` se aprovada).
    function isStrictContextAllowed(StrictSafetyContext calldata ctx, bytes calldata payload)
        external
        view
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason);

    /// @notice Avaliação transacional sob `StrictSafetyContext` (fail-closed, sem aprovação por omissão).
    /// @dev Emite `SafetyVetoRecorded` em caso de rejeição e nunca muta o orçamento de rate-limit.
    /// @param ctx Contexto estrito completo da proposta, política, cadeia, escopo, gás e conformidade.
    /// @param payload Carga útil pseudonimizada submetida para guarda anti-PII bruto.
    /// @return allowed Verdadeiro apenas quando todos os invariantes de segurança e conformidade são satisfeitos.
    /// @return reasonCode Código canônico `APPROVED`, `SAFETY_VETO`, `SAFETY_HOLD` ou `REJECTED_*`.
    /// @return vetoReason Razão detalhada do veto quando rejeitada (`bytes32(0)` se aprovada).
    function evaluateStrictAction(StrictSafetyContext calldata ctx, bytes calldata payload)
        external
        returns (bool allowed, bytes32 reasonCode, bytes32 vetoReason);
}

/// @title ISafetyPlaneV2
/// @notice Extensão retrocompatível de `ISafetyPlane` com consulta `effectiveMaxGas` por modelo
///         e contabilização econômica de gás consumido por janela temporal.
interface ISafetyPlaneV2 is ISafetyPlane {
    /// @notice Retorna o limite efetivo de gás (`modelMaxGas[modelId]` ou `defaultMaxGas`) para `IChatModel.chat`.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @return maxGas Teto de gás configurado (0 é rejeitado em modo fail-closed pelo ActionGate).
    function effectiveMaxGas(bytes32 modelId) external view returns (uint256 maxGas);

    /// @notice Retorna o orçamento padrão de gás por janela temporal (`0` desabilita o teto econômico padrão;
    ///         o contrato `SafetyPlane` de produção inicializa com default não-nulo seguro desde o deploy).
    function defaultWindowGasBudget() external view returns (uint256);

    /// @notice Contabiliza o gás efetivamente consumido por `IChatModel.chat` na janela temporal atual.
    /// @dev Deve ser chamada exclusivamente pelo `authorizedGate` após toda invocação de `IChatModel.chat`,
    ///      tanto em sucesso quanto em falha OOG/revert (`!chatOk`), para abater o gás queimado de
    ///      `windowGasUsed[modelId][windowId]` e impedir loops de griefing sem contabilização econômica.
    /// @param modelId Identificador imutável do modelo no ModelRegistry.
    /// @param gasUsed Quantidade de gás efetivamente consumida durante `IChatModel.chat`.
    function recordGasConsumption(bytes32 modelId, uint256 gasUsed) external;
}

/// @title ISafetyPlaneV3
/// @notice Extensão retrocompatível de `ISafetyPlaneV2` com transição atômica em duas fases (`stage`/`activate`)
///         para bundles imutáveis `AtomicPolicyEpoch`.
interface ISafetyPlaneV3 is ISafetyPlaneV2 {
    /// @notice Emitido quando um bundle `AtomicPolicyEpoch` candidato é gravado em staging (inativo).
    event PolicyEpochStaged(
        uint256 indexed epochId,
        bytes32 indexed policyId,
        uint256 indexed policyVersion,
        bool requireRegisteredClaim,
        bool requireActionScope
    );

    /// @notice Emitido quando um bundle `AtomicPolicyEpoch` staged é promovido atomicamente para ativo.
    event PolicyEpochActivated(
        uint256 indexed previousEpochId,
        uint256 indexed activeEpochId,
        bytes32 indexed policyId,
        uint256 policyVersion,
        bool requireRegisteredClaim,
        bool requireActionScope
    );

    /// @notice Grava um candidato imutável `AtomicPolicyEpoch` sem ativá-lo.
    /// @param policyId Identificador da política no `AegisPolicyRegistry`.
    /// @param policyVersion Versão da política no `AegisPolicyRegistry`.
    /// @param requireRegisteredClaim Exigência de alegação tipada registrada para `proposalHash`.
    /// @param requireActionScope Exigência estrita de `actionScope != bytes32(0)` quando a política define escopo.
    /// @return epochId Identificador monotônico do bundle gravado em staging.
    function stagePolicyEpoch(
        bytes32 policyId,
        uint256 policyVersion,
        bool requireRegisteredClaim,
        bool requireActionScope
    ) external returns (uint256 epochId);

    /// @notice Promove atomicamente um `epochId` staged para `activeEpochId` em uma única escrita de storage.
    /// @dev Reverte se `policyRegistry.isPolicyVersionActive` falhar no momento da ativação e preserva
    ///      integralmente todos os vetos e estados `HOLD` pendentes.
    /// @param epochId Identificador do bundle previamente gravado via `stagePolicyEpoch`.
    function activatePolicyEpoch(uint256 epochId) external;

    /// @notice Retorna o identificador do bundle `AtomicPolicyEpoch` atualmente ativo (`0` se nenhum foi ativado).
    function activeEpochId() external view returns (uint256);

    /// @notice Retorna o bundle `AtomicPolicyEpoch` gravado para `epochId`.
    function getPolicyEpoch(uint256 epochId) external view returns (AtomicPolicyEpoch memory);

    /// @notice Retorna o bundle `AtomicPolicyEpoch` atualmente ativo.
    function getActivePolicyEpoch() external view returns (AtomicPolicyEpoch memory);
}

/// @title ISafetyPlaneV4
/// @notice Extensão retrocompatível de `ISafetyPlaneV3` com verificação on-chain `EP-QUORUM`
///         (2-HIGH / 3-CRITICAL, janela `approval_window` de 24h a 72h e ordenação estrita `requires_order`),
///         consumível via RPC pelo sidecar off-chain e opcionalmente aplicada em `isActionAllowed`.
interface ISafetyPlaneV4 is ISafetyPlaneV3 {
    /// @notice Nível de risco EP-QUORUM (`HIGH` exige quórum mínimo 2; `CRITICAL` exige quórum mínimo 3).
    enum EpQuorumRiskTier {
        NONE,
        HIGH,
        CRITICAL
    }

    /// @notice Snapshot imutável/auditável de uma solicitação de quórum EP-QUORUM.
    struct EpQuorumState {
        bool exists;
        bool revoked;
        EpQuorumRiskTier riskTier;
        uint8 requiredApprovals;
        uint8 approvalCount;
        uint64 approvalWindow;
        uint64 openedAt;
        uint64 expiresAt;
        bool requiresOrder;
        uint64 policyEpochId;
    }

    /// @notice Emitido quando a aplicação obrigatória de EP-QUORUM em `isActionAllowed` é alternada.
    event EpQuorumEnforcedUpdated(bool enforced);

    /// @notice Emitido quando um aprovador EP-QUORUM é autorizado ou revogado.
    event EpQuorumApproverUpdated(address indexed approver, bool allowed);

    /// @notice Emitido quando uma solicitação EP-QUORUM é aberta para uma proposta.
    event EpQuorumRequestOpened(
        bytes32 indexed proposalHash,
        EpQuorumRiskTier indexed riskTier,
        uint8 requiredApprovals,
        uint64 approvalWindow,
        uint64 expiresAt,
        bool requiresOrder,
        address indexed opener
    );

    /// @notice Emitido quando um aprovador elegível registra aprovação em uma solicitação EP-QUORUM.
    event EpQuorumApprovalRecorded(
        bytes32 indexed proposalHash,
        address indexed approver,
        uint8 approvalCount,
        uint8 requiredApprovals,
        uint8 sequenceIndex
    );

    /// @notice Emitido quando uma solicitação EP-QUORUM é revogada em modo fail-closed.
    event EpQuorumRevoked(bytes32 indexed proposalHash, address indexed actor, bytes32 reasonCode);

    /// @notice Retorna verdadeiro quando o `SafetyPlane` impõe EP-QUORUM em `isActionAllowed` para políticas HIGH/CRITICAL.
    function epQuorumEnforced() external view returns (bool);

    /// @notice Retorna verdadeiro se `account` é um aprovador elegível para EP-QUORUM (Warden ou aprovador registrado).
    function isEpQuorumApprover(address account) external view returns (bool);

    /// @notice Abre uma solicitação EP-QUORUM para `proposalHash` com nível de risco (`HIGH`=2, `CRITICAL`=3),
    ///         janela `approvalWindow` (24h..72h), flag `requiresOrder` e lista opcional/obrigatória de aprovadores.
    function openEpQuorumRequest(
        bytes32 proposalHash,
        EpQuorumRiskTier riskTier,
        uint64 approvalWindow,
        bool requiresOrder,
        address[] calldata approvers
    ) external;

    /// @notice Registra a aprovação do chamador para uma solicitação EP-QUORUM ativa dentro da janela.
    function approveEpQuorum(bytes32 proposalHash) external;

    /// @notice Revoga imediatamente uma solicitação EP-QUORUM em modo fail-closed.
    function revokeEpQuorum(bytes32 proposalHash, bytes32 reasonCode) external;

    /// @notice Verifica em modo somente-leitura (consumível via RPC) se `proposalHash` satisfaz o quórum EP-QUORUM.
    function verifyEpQuorum(bytes32 proposalHash) external view returns (bool satisfied, bytes32 reasonCode);

    /// @notice Verifica em modo somente-leitura se `proposalHash` satisfaz EP-QUORUM com nível mínimo `minRiskTier`.
    function verifyEpQuorumForTier(bytes32 proposalHash, EpQuorumRiskTier minRiskTier)
        external
        view
        returns (bool satisfied, bytes32 reasonCode);

    /// @notice Retorna o estado completo da solicitação EP-QUORUM para `proposalHash`.
    function getEpQuorumState(bytes32 proposalHash) external view returns (EpQuorumState memory);

    /// @notice Retorna a lista configurada de aprovadores (ordenada quando `requiresOrder == true`).
    function getEpQuorumApprovers(bytes32 proposalHash) external view returns (address[] memory);

    /// @notice Retorna a sequência efetiva de endereços que aprovaram `proposalHash`.
    function getEpQuorumApprovalOrder(bytes32 proposalHash) external view returns (address[] memory);
}

/// @title ISafetyPlaneV5
/// @notice Extensão retrocompatível de `ISafetyPlaneV4` com ancoragem on-chain de prova
///         `LEASH full-chain` (`R-I36`) e metadados do bound `Zombie` (`R-I37`) para solicitações
///         `EP-QUORUM` de risco `CRITICAL`.
interface ISafetyPlaneV5 is ISafetyPlaneV4 {
    /// @notice Prova on-chain de cadeia completa de beacons `LEASH` (`R-I36`).
    struct LeashFullChainProof {
        bytes32 rootBeaconHash;
        bytes32 tipBeaconHash;
        bytes32 chainCommitmentHash;
        uint64 chainDepth;
        uint64 leashEpoch;
        uint64 attestedAt;
        uint64 expiresAt;
        bool fullChainVerified;
    }

    /// @notice Metadados on-chain do envelope de contenção `Zombie` (`R-I37`).
    struct ZombieBoundMetadata {
        uint64 maxZombieTtlSecs;
        uint32 observedZombieCount;
        uint32 maxZombieProcesses;
        bytes32 boundCommitmentHash;
        bool failClosedReaperArmed;
    }

    /// @notice Registro ancorado de `LEASH full-chain` (`R-I36`) e `Zombie` bound (`R-I37`) por proposta.
    struct EpQuorumLeashZombieAnchor {
        bool anchored;
        bool revoked;
        LeashFullChainProof leashProof;
        ZombieBoundMetadata zombieBound;
        address anchoredBy;
        uint64 anchoredAt;
    }

    /// @notice Emitido quando a exigência de `LEASH full-chain` e bound `Zombie` em `CRITICAL` é alternada.
    event EpQuorumLeashEnforcedUpdated(bool enforced);

    /// @notice Emitido quando uma prova `LEASH full-chain` (`R-I36`) e metadados `Zombie` (`R-I37`) são ancorados.
    event EpQuorumLeashZombieAnchored(
        bytes32 indexed proposalHash,
        bytes32 indexed chainCommitmentHash,
        bytes32 indexed boundCommitmentHash,
        uint64 leashEpoch,
        uint64 expiresAt,
        uint64 maxZombieTtlSecs,
        address actor
    );

    /// @notice Emitido quando a ancoragem `LEASH`/`Zombie` de uma proposta é revogada em modo fail-closed.
    event EpQuorumLeashZombieRevoked(bytes32 indexed proposalHash, address indexed actor, bytes32 reasonCode);

    /// @notice Retorna verdadeiro quando o `SafetyPlane` exige prova `LEASH full-chain` (`R-I36`) e
    ///         metadados `Zombie` (`R-I37`) para solicitações `EP-QUORUM` de risco `CRITICAL`.
    function epQuorumLeashEnforced() external view returns (bool);

    /// @notice Ancora a prova `LEASH full-chain` (`R-I36`) e os metadados `Zombie` (`R-I37`) de `proposalHash`.
    function anchorEpQuorumLeashAndZombie(
        bytes32 proposalHash,
        LeashFullChainProof calldata leashProof,
        ZombieBoundMetadata calldata zombieBound
    ) external;

    /// @notice Revoga imediatamente em modo fail-closed a ancoragem `LEASH`/`Zombie` de `proposalHash`.
    function revokeEpQuorumLeashAnchor(bytes32 proposalHash, bytes32 reasonCode) external;

    /// @notice Retorna o estado completo da ancoragem `LEASH full-chain` e `Zombie` bound para `proposalHash`.
    function getEpQuorumLeashZombieAnchor(bytes32 proposalHash) external view returns (EpQuorumLeashZombieAnchor memory);
}
