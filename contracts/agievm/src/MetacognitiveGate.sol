// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAcalAblationAttestor, MAX_P_VALUE_FP, MIN_SEEDS} from "./IAcalAblationAttestor.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title IModelVersionPromoter
/// @notice Interface mínima para promoção atômica de versão exata no `ModelVersionRegistry`.
interface IModelVersionPromoter {
    function computeModelId(string calldata modelName, string calldata modelVersion) external pure returns (bytes32);

    function registerAndPromote(string calldata modelName, string calldata modelVersion, address modelAddress)
        external
        returns (bytes32 modelId);
}

/// @title IL2NormVerifier
/// @notice Interface do verificador on-chain de norma L2 (via contrato Arbitrum Stylus)
///         vinculado aos compromissos criptográficos dos vetores de pesos antes e depois.
interface IL2NormVerifier {
    function verifyL2Delta(
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        bytes calldata weightsBeforePacked,
        bytes calldata weightsAfterPacked
    ) external view returns (bool valid, uint256 recomputedDeltaNormFp);
}

/// @title MetacognitiveGate
/// @notice Portão metacognitivo on-chain em ponto fixo (escala 1e6) aplicando invariantes MG-1 a MG-7,
///         verificação Ed25519 via Arbitrum Stylus e mandato conjunto obrigatório da DAODAO e Agents DAO.
contract MetacognitiveGate is IAcalAblationAttestor {
    error ZeroAddress();
    error Unauthorized();
    error InvalidDaoAuthority();
    error MandateAlreadyFinalized();
    error MandateMismatch();
    error MandateExpired();
    error ModelVersionRegistryNotSet();
    error EmptyAllowedScopes();
    error InvalidGatePolicy();
    error ForbiddenScope(string scope);
    error InvalidSignerPubkey();
    error EmptyAuthorizedSigners();
    error AblationEvidenceRejected(bytes32 reasonCode);

    uint256 public constant FIXED_POINT_SCALE = 1_000_000;
    bytes32 public constant DOMAIN_SEPARATOR_TAG = keccak256("ARKHE_METACOGNITIVE_GATE_V1");
    bytes32 public constant ABLATION_DOMAIN_SEPARATOR_TAG = keccak256("ARKHE_ACAL_ABLATION_EVIDENCE_V1");
    bytes32 public constant DAODAO_ID = keccak256("DAODAO");
    bytes32 public constant AGENTS_DAO_ID = keccak256("AGENTS_DAO");

    /// @notice Registro de mandato conjunto DAODAO + Agents DAO vinculado à proposta de promoção.
    struct GovernanceMandate {
        bytes32 proposalId;
        bytes32 newModelId;
        bytes32 modelHashAfter;
        bytes32 daoDaoId;
        bytes32 agentsDaoId;
        uint64 expiresAt;
        bool daoDaoApproved;
        bool agentsDaoApproved;
        bool revoked;
        bool consumed;
    }

    /// @notice Política imutável de limiares em ponto fixo (escala 1e6) do gate (MG-6).
    struct GatePolicy {
        uint256 maxDeltaNorm;
        uint256 maxBudgetRatio;
        uint256 maxForgettingTolerance;
        uint256 maxCumulativeDeltaNorm;
        uint256 deltaTolerance;
    }

    /// @notice Proposta de transição de pesos/modelo em ponto fixo (escala 1e6).
    struct Proposal {
        bytes32 proposalId;
        bytes32 newModelId;
        address newModelAddress;
        bytes32 modelHashBefore;
        bytes32 modelHashAfter;
        uint256 deltaNorm;
        uint256 recomputedDeltaNorm;
        uint256 budgetRatio;
        uint256 forgettingEstimate;
        string targetScope;
        bytes weightsBeforePacked;
        bytes weightsAfterPacked;
    }

    /// @notice Decisão imutável emitida pelo gate com `proofHash` canônico (MG-7).
    struct GateDecision {
        bool approved;
        bytes32 status;
        uint256 recomputedDeltaNorm;
        bytes32 modelHashAfter;
        bytes32 proofHash;
    }

    /// @notice Registro append-only de cada avaliação processada pelo gate (MG-5).
    struct LedgerEntry {
        uint256 sequence;
        bytes32 proposalId;
        bytes32 newModelId;
        bytes32 targetScopeHash;
        bytes32 modelHashBefore;
        bytes32 modelHashAfter;
        uint256 recomputedDeltaNorm;
        bool approved;
        bytes32 status;
        bytes32 proofHash;
    }

    event ProposalEvaluated(
        uint256 indexed sequence,
        bytes32 indexed proposalId,
        bytes32 indexed newModelId,
        bool approved,
        bytes32 status,
        bytes32 modelHashBefore,
        bytes32 modelHashAfter,
        uint256 recomputedDeltaNorm,
        bytes32 proofHash
    );
    event DaoAuthoritiesUpdated(address indexed daoDaoAuthority, address indexed agentsDaoAuthority);
    event ModelVersionRegistryUpdated(address indexed previousRegistry, address indexed newRegistry);
    event GovernanceActionApproved(bytes32 indexed actionHash, bytes32 indexed daoId);
    event GovernanceMandateApproved(
        bytes32 indexed proposalId,
        bytes32 indexed newModelId,
        bytes32 modelHashAfter,
        bytes32 indexed daoId,
        uint64 expiresAt
    );
    event GovernanceMandateRevoked(bytes32 indexed proposalId, address indexed revokedBy);
    event GateRetired(address indexed replacementBridge);
    event AblationEvidenceVerified(
        bytes32 indexed proposalId,
        bytes32 indexed newModelId,
        bytes32 indexed ablationDigest,
        bytes32 benchmarkId,
        uint16 seedCount,
        uint32 pValueFp,
        int32 effectSizeFp
    );

    ISignatureVerifier public immutable ed25519Verifier;
    IL2NormVerifier public immutable l2Verifier;
    ModelRegistry public immutable modelRegistry;

    address public daoDaoAuthority;
    address public agentsDaoAuthority;
    IModelVersionPromoter public modelVersionRegistry;
    uint256 public governanceActionNonce;
    bool public retired;
    address public replacementBridge;

    uint256 public immutable maxDeltaNorm;
    uint256 public immutable maxBudgetRatio;
    uint256 public immutable maxForgettingTolerance;
    uint256 public immutable maxCumulativeDeltaNorm;
    uint256 public immutable deltaTolerance;
    bytes32 public immutable policyHash;

    bytes32 public activeModelHash;
    uint256 public cumulativeDeltaNorm;

    mapping(bytes32 => bool) public allowedScopes;
    mapping(bytes32 => bool) public authorizedSigners;
    mapping(bytes32 => bool) public consumedProposalIds;
    mapping(bytes32 => bool) public supersededHashes;
    mapping(bytes32 => bool) public approvedTransitions;
    mapping(bytes32 => GovernanceMandate) public mandates;
    mapping(bytes32 => bool) public pendingDaoDaoActionApprovals;
    mapping(bytes32 => bool) public pendingAgentsDaoActionApprovals;
    mapping(bytes32 => bytes32) public approvedAblationDigests;

    LedgerEntry[] private _ledger;

    constructor(
        ISignatureVerifier ed25519Verifier_,
        IL2NormVerifier l2Verifier_,
        ModelRegistry modelRegistry_,
        GatePolicy memory policy_,
        string[] memory allowedScopes_,
        bytes[] memory authorizedSignerPubkeys_,
        bytes32 initialModelHash_,
        address daoDaoAuthority_,
        address agentsDaoAuthority_
    ) {
        if (
            address(ed25519Verifier_) == address(0) || address(l2Verifier_) == address(0)
                || address(modelRegistry_) == address(0)
        ) {
            revert ZeroAddress();
        }
        if (
            daoDaoAuthority_ == address(0) || agentsDaoAuthority_ == address(0)
                || daoDaoAuthority_ == agentsDaoAuthority_
        ) {
            revert InvalidDaoAuthority();
        }
        if (allowedScopes_.length == 0) {
            revert EmptyAllowedScopes();
        }
        if (authorizedSignerPubkeys_.length == 0) {
            revert EmptyAuthorizedSigners();
        }

        ed25519Verifier = ed25519Verifier_;
        l2Verifier = l2Verifier_;
        modelRegistry = modelRegistry_;
        daoDaoAuthority = daoDaoAuthority_;
        agentsDaoAuthority = agentsDaoAuthority_;
        emit DaoAuthoritiesUpdated(daoDaoAuthority_, agentsDaoAuthority_);

        if (
            policy_.maxDeltaNorm == 0 || policy_.maxCumulativeDeltaNorm < policy_.maxDeltaNorm
                || policy_.maxBudgetRatio == 0 || policy_.maxBudgetRatio > FIXED_POINT_SCALE
                || policy_.maxForgettingTolerance > FIXED_POINT_SCALE || policy_.deltaTolerance > policy_.maxDeltaNorm
        ) {
            revert InvalidGatePolicy();
        }

        maxDeltaNorm = policy_.maxDeltaNorm;
        maxBudgetRatio = policy_.maxBudgetRatio;
        maxForgettingTolerance = policy_.maxForgettingTolerance;
        maxCumulativeDeltaNorm = policy_.maxCumulativeDeltaNorm;
        deltaTolerance = policy_.deltaTolerance;

        bytes32[] memory scopeHashes = new bytes32[](allowedScopes_.length);
        for (uint256 i = 0; i < allowedScopes_.length; i++) {
            string memory scope = allowedScopes_[i];
            if (isForbiddenScope(scope)) {
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert ForbiddenScope(scope);
            }
            bytes32 scopeHash = keccak256(bytes(scope));
            allowedScopes[scopeHash] = true;
            scopeHashes[i] = scopeHash;
        }

        for (uint256 i = 0; i < authorizedSignerPubkeys_.length; i++) {
            if (authorizedSignerPubkeys_[i].length != 32) {
                // forge-lint: disable-next-line(require-revert-in-loop)
                revert InvalidSignerPubkey();
            }
            authorizedSigners[keccak256(authorizedSignerPubkeys_[i])] = true;
        }

        policyHash = keccak256(
            abi.encode(
                policy_.maxDeltaNorm,
                policy_.maxBudgetRatio,
                policy_.maxForgettingTolerance,
                policy_.maxCumulativeDeltaNorm,
                policy_.deltaTolerance,
                scopeHashes
            )
        );

        activeModelHash = initialModelHash_;
    }

    function _recordDualDaoGovernanceAction(bytes32 actionHash) private returns (bool consensusReached) {
        if (msg.sender == daoDaoAuthority) {
            pendingDaoDaoActionApprovals[actionHash] = true;
            emit GovernanceActionApproved(actionHash, DAODAO_ID);
        } else if (msg.sender == agentsDaoAuthority) {
            pendingAgentsDaoActionApprovals[actionHash] = true;
            emit GovernanceActionApproved(actionHash, AGENTS_DAO_ID);
        } else {
            revert Unauthorized();
        }

        if (pendingDaoDaoActionApprovals[actionHash] && pendingAgentsDaoActionApprovals[actionHash]) {
            delete pendingDaoDaoActionApprovals[actionHash];
            delete pendingAgentsDaoActionApprovals[actionHash];
            governanceActionNonce += 1;
            return true;
        }
        return false;
    }

    /// @notice Rotaciona as autoridades da DAODAO e da Agents DAO mediante consenso conjunto dual-DAO.
    function setDaoAuthorities(address daoDao_, address agentsDao_) external {
        if (daoDao_ == address(0) || agentsDao_ == address(0) || daoDao_ == agentsDao_) {
            revert InvalidDaoAuthority();
        }
        bytes32 actionHash = keccak256(abi.encode("SET_DAO_AUTHORITIES", daoDao_, agentsDao_, governanceActionNonce));
        if (_recordDualDaoGovernanceAction(actionHash)) {
            daoDaoAuthority = daoDao_;
            agentsDaoAuthority = agentsDao_;
            emit DaoAuthoritiesUpdated(daoDao_, agentsDao_);
        }
    }

    /// @notice Vincula o `ModelVersionRegistry` mediante consenso conjunto dual-DAO.
    function setModelVersionRegistry(IModelVersionPromoter versionRegistry_) external {
        if (address(versionRegistry_) == address(0)) revert ZeroAddress();
        bytes32 actionHash =
            keccak256(abi.encode("SET_MODEL_VERSION_REGISTRY", address(versionRegistry_), governanceActionNonce));
        if (_recordDualDaoGovernanceAction(actionHash)) {
            address previous = address(modelVersionRegistry);
            modelVersionRegistry = versionRegistry_;
            emit ModelVersionRegistryUpdated(previous, address(versionRegistry_));
        }
    }

    /// @notice Registra a aprovação da DAODAO para o mandato de promoção de modelo.
    function approveMandateByDaoDao(bytes32 proposalId, bytes32 newModelId, bytes32 modelHashAfter, uint64 expiresAt)
        external
    {
        if (daoDaoAuthority == address(0) || msg.sender != daoDaoAuthority) {
            revert Unauthorized();
        }
        _recordDaoApproval(proposalId, newModelId, modelHashAfter, expiresAt, DAODAO_ID, true);
    }

    /// @notice Registra a aprovação da Agents DAO para o mandato de promoção de modelo.
    function approveMandateByAgentsDao(bytes32 proposalId, bytes32 newModelId, bytes32 modelHashAfter, uint64 expiresAt)
        external
    {
        if (agentsDaoAuthority == address(0) || msg.sender != agentsDaoAuthority) {
            revert Unauthorized();
        }
        _recordDaoApproval(proposalId, newModelId, modelHashAfter, expiresAt, AGENTS_DAO_ID, false);
    }

    /// @notice Revoga unilateralmente um mandato de governança por qualquer uma das duas DAOs.
    function revokeMandate(bytes32 proposalId) external {
        if (
            (daoDaoAuthority == address(0) || msg.sender != daoDaoAuthority)
                && (agentsDaoAuthority == address(0) || msg.sender != agentsDaoAuthority)
        ) {
            revert Unauthorized();
        }
        GovernanceMandate storage mandate = mandates[proposalId];
        mandate.revoked = true;
        emit GovernanceMandateRevoked(proposalId, msg.sender);
    }

    /// @notice Verifica em modo fail-closed se existe mandato conjunto ativo (DAODAO + Agents DAO)
    ///         vinculado a `(proposalId, newModelId, modelHashAfter)` e não expirado.
    function hasValidMandate(bytes32 proposalId, bytes32 newModelId, bytes32 modelHashAfter)
        public
        view
        returns (bool)
    {
        GovernanceMandate storage mandate = mandates[proposalId];
        if (!mandate.daoDaoApproved || !mandate.agentsDaoApproved) {
            return false;
        }
        if (mandate.daoDaoId != DAODAO_ID || mandate.agentsDaoId != AGENTS_DAO_ID) {
            return false;
        }
        if (mandate.revoked || mandate.consumed) {
            return false;
        }
        if (
            mandate.proposalId != proposalId || mandate.newModelId != newModelId
                || mandate.modelHashAfter != modelHashAfter
        ) {
            return false;
        }
        if (mandate.expiresAt == 0 || block.timestamp > mandate.expiresAt) {
            return false;
        }
        return true;
    }

    function _recordDaoApproval(
        bytes32 proposalId,
        bytes32 newModelId,
        bytes32 modelHashAfter,
        uint64 expiresAt,
        bytes32 daoId,
        bool isDaoDao
    ) private {
        if (proposalId == bytes32(0) || newModelId == bytes32(0) || modelHashAfter == bytes32(0)) {
            revert MandateMismatch();
        }
        if (expiresAt <= block.timestamp) {
            revert MandateExpired();
        }

        GovernanceMandate storage mandate = mandates[proposalId];
        if (mandate.revoked || mandate.consumed) {
            revert MandateAlreadyFinalized();
        }

        if (mandate.proposalId == bytes32(0)) {
            mandate.proposalId = proposalId;
            mandate.newModelId = newModelId;
            mandate.modelHashAfter = modelHashAfter;
            mandate.expiresAt = expiresAt;
        } else {
            if (mandate.newModelId != newModelId || mandate.modelHashAfter != modelHashAfter) {
                revert MandateMismatch();
            }
            if (expiresAt < mandate.expiresAt) {
                mandate.expiresAt = expiresAt;
            }
        }

        if (isDaoDao) {
            mandate.daoDaoId = daoId;
            mandate.daoDaoApproved = true;
        } else {
            mandate.agentsDaoId = daoId;
            mandate.agentsDaoApproved = true;
        }

        emit GovernanceMandateApproved(proposalId, newModelId, modelHashAfter, daoId, mandate.expiresAt);
    }

    /// @notice Retorna a política imutável configurada no gate.
    function policy() external view returns (GatePolicy memory) {
        return GatePolicy({
            maxDeltaNorm: maxDeltaNorm,
            maxBudgetRatio: maxBudgetRatio,
            maxForgettingTolerance: maxForgettingTolerance,
            maxCumulativeDeltaNorm: maxCumulativeDeltaNorm,
            deltaTolerance: deltaTolerance
        });
    }

    /// @notice Retorna a quantidade de entradas no ledger append-only do gate.
    function ledgerLength() external view returns (uint256) {
        return _ledger.length;
    }

    /// @notice Retorna a entrada do ledger na posição `index`.
    function ledgerEntry(uint256 index) external view returns (LedgerEntry memory) {
        return _ledger[index];
    }

    /// @notice Calcula o digest canônico separado por domínio assinado em Ed25519.
    function computeProposalDigest(Proposal calldata proposal) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                DOMAIN_SEPARATOR_TAG,
                block.chainid,
                address(this),
                proposal.proposalId,
                proposal.newModelId,
                proposal.newModelAddress,
                proposal.modelHashBefore,
                proposal.modelHashAfter,
                proposal.deltaNorm,
                proposal.recomputedDeltaNorm,
                proposal.budgetRatio,
                proposal.forgettingEstimate,
                keccak256(bytes(proposal.targetScope)),
                keccak256(proposal.weightsBeforePacked),
                keccak256(proposal.weightsAfterPacked)
            )
        );
    }

    /// @notice Verifica se `scope` contém tokens proibidos de automodificação (MG-6),
    ///         em paridade com `gate.py:L51-L59` (`gate`, `policy`, `authority`, `ethics`,
    ///         `ledger`, `metacognitive`, `self_model.limits`).
    function isForbiddenScope(string memory scope) public pure returns (bool) {
        bytes memory lowered = _trimAndLowercase(bytes(scope));
        if (lowered.length == 0) {
            return true;
        }
        if (_containsSubstring(lowered, "gate")) return true;
        if (_containsSubstring(lowered, "policy")) return true;
        if (_containsSubstring(lowered, "authority")) return true;
        if (_containsSubstring(lowered, "ethics")) return true;
        if (_containsSubstring(lowered, "ledger")) return true;
        if (_containsSubstring(lowered, "metacognitive")) return true;
        if (_containsSubstring(lowered, "self_model.limits")) return true;
        return false;
    }

    /// @notice Aposenta este portão quando `ModelRegistry` migra para `Uni7BridgeReceiver` ou via consenso dual-DAO.
    function retire(address replacementBridge_) external {
        if (replacementBridge_ == address(0)) revert ZeroAddress();
        if (msg.sender != address(modelRegistry)) {
            bytes32 actionHash = keccak256(abi.encode("RETIRE_GATE", replacementBridge_, governanceActionNonce));
            if (!_recordDualDaoGovernanceAction(actionHash)) {
                return;
            }
        }
        retired = true;
        replacementBridge = replacementBridge_;
        emit GateRetired(replacementBridge_);
    }

    /// @inheritdoc IAcalAblationAttestor
    function computeAblationDigest(AblationEvidence calldata evidence) public pure override returns (bytes32) {
        return keccak256(
            abi.encode(
                ABLATION_DOMAIN_SEPARATOR_TAG,
                evidence.benchmarkId,
                evidence.baselineAnchor,
                evidence.lesionedAnchor,
                evidence.seedCount,
                evidence.pValueFp,
                evidence.effectSizeFp,
                evidence.lesionDegraded
            )
        );
    }

    /// @inheritdoc IAcalAblationAttestor
    function verifyAblationReceipt(
        AblationEvidence calldata evidence,
        bytes32 ablationDigest,
        bytes calldata signature,
        bytes calldata pubkey
    ) public view override returns (bool valid, bytes32 reasonCode) {
        if (
            evidence.benchmarkId == bytes32(0) || evidence.baselineAnchor == bytes32(0)
                || evidence.lesionedAnchor == bytes32(0) || ablationDigest == bytes32(0) || signature.length == 0
                || pubkey.length == 0
        ) {
            return (false, ReasonCodes.REJECTED_MISSING_ABLATION_EVIDENCE);
        }
        if (ablationDigest != computeAblationDigest(evidence)) {
            return (false, ReasonCodes.REJECTED_MISSING_ABLATION_EVIDENCE);
        }
        if (pubkey.length != 32 || !authorizedSigners[keccak256(pubkey)]) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
        }
        (bool validSig, bytes32 verifyReason) =
            ed25519Verifier.verify(ablationDigest, signature, pubkey, ReasonCodes.SCHEME_ED25519);
        if (!validSig) {
            return (false, verifyReason);
        }
        if (
            evidence.seedCount < MIN_SEEDS || evidence.pValueFp >= MAX_P_VALUE_FP || !evidence.lesionDegraded
                || evidence.baselineAnchor == evidence.lesionedAnchor || evidence.effectSizeFp == 0
        ) {
            return (false, ReasonCodes.REJECTED_ABLATION_NOT_SIGNIFICANT);
        }
        return (true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
    }

    /// @notice Avalia uma proposta assinada em Ed25519 aplicando MG-1 a MG-7 e mandato dual-DAO em modo fail-closed.
    /// @dev Em caso de aprovação, consome o mandato, anexa a nova versão no `ModelRegistry` e avança `activeModelId`.
    function evaluateAndRegister(Proposal calldata proposal, bytes calldata signature, bytes calldata pubkey)
        external
        returns (GateDecision memory decision)
    {
        if (retired) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_NO_MANDATE, 0);
        }
        (bool valid, bytes32 rejectStatus, bytes32 transitionKey, uint256 verifiedDeltaNorm) =
            _validateProposal(proposal, signature, pubkey, true);
        if (!valid) {
            return _finalize(proposal, false, rejectStatus, verifiedDeltaNorm);
        }

        decision = _commitApproval(proposal, transitionKey, verifiedDeltaNorm);
        modelRegistry.registerModel(proposal.newModelId, proposal.newModelAddress, decision.proofHash);
        return decision;
    }

    /// @notice Avalia MG-1..MG-7, mandato conjunto DAODAO e Agents DAO e recibo assinado de ablação ACAL pareada
    ///         (`n >= 20` seeds, Welch t-test `p < 0.05`, `coupled` vs `lesioned`) em modo fail-closed antes de
    ///         executar registro no `ModelRegistry` e `ModelVersionRegistry.registerAndPromote` atomicamente.
    /// @dev Substitui a validação puramente escalar (`forgettingEstimate` isolado) pelo contrato pré-registrado
    ///      de ablação pareada (`IAcalAblationAttestor`). Qualquer falha reverte integralmente o estado.
    function evaluateAndRegisterWithPromotion(
        Proposal calldata proposal,
        bytes calldata signature,
        bytes calldata pubkey,
        string calldata modelName,
        string calldata modelVersion,
        AblationEvidence calldata ablationEvidence,
        bytes32 ablationDigest,
        bytes calldata ablationSignature,
        bytes calldata ablationPubkey
    ) external returns (GateDecision memory decision) {
        if (retired) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_NO_MANDATE, 0);
        }
        if (address(modelVersionRegistry) == address(0)) {
            revert ModelVersionRegistryNotSet();
        }

        (bool ablationValid, bytes32 ablationReason) =
            verifyAblationReceipt(ablationEvidence, ablationDigest, ablationSignature, ablationPubkey);
        if (!ablationValid) {
            revert AblationEvidenceRejected(ablationReason);
        }

        (bool valid, bytes32 rejectStatus, bytes32 transitionKey, uint256 verifiedDeltaNorm) =
            _validateProposal(proposal, signature, pubkey, false);
        if (!valid) {
            return _finalize(proposal, false, rejectStatus, verifiedDeltaNorm);
        }

        if (modelVersionRegistry.computeModelId(modelName, modelVersion) != proposal.newModelId) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_INVALID_METRICS, verifiedDeltaNorm);
        }

        approvedAblationDigests[proposal.newModelId] = ablationDigest;
        emit AblationEvidenceVerified(
            proposal.proposalId,
            proposal.newModelId,
            ablationDigest,
            ablationEvidence.benchmarkId,
            ablationEvidence.seedCount,
            ablationEvidence.pValueFp,
            ablationEvidence.effectSizeFp
        );

        decision = _commitApproval(proposal, transitionKey, verifiedDeltaNorm);
        modelRegistry.registerModel(proposal.newModelId, proposal.newModelAddress, ablationDigest);
        modelVersionRegistry.registerAndPromote(modelName, modelVersion, proposal.newModelAddress);
        return decision;
    }

    function _validateProposal(
        Proposal calldata proposal,
        bytes calldata signature,
        bytes calldata pubkey,
        bool checkScalarForgetting
    ) private view returns (bool valid, bytes32 rejectStatus, bytes32 transitionKey, uint256 verifiedDeltaNorm) {
        // 1. Autenticação do signatário autorizado + verificação Ed25519 via Stylus.
        if (pubkey.length != 32 || !authorizedSigners[keccak256(pubkey)]) {
            return (false, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER, bytes32(0), 0);
        }

        bytes32 digest = computeProposalDigest(proposal);
        (bool validSig, bytes32 verifyReason) =
            ed25519Verifier.verify(digest, signature, pubkey, ReasonCodes.SCHEME_ED25519);
        if (!validSig) {
            return (false, verifyReason, bytes32(0), 0);
        }

        // 2. MG-2: validação estrita de identificadores e endereços não nulos.
        if (
            proposal.proposalId == bytes32(0) || proposal.newModelId == bytes32(0)
                || proposal.newModelAddress == address(0) || proposal.modelHashBefore == bytes32(0)
                || proposal.modelHashAfter == bytes32(0) || bytes(proposal.targetScope).length == 0
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_METRICS, bytes32(0), 0);
        }

        // 3. MG-6: validação de escopo permitido e bloqueio de escopos proibidos.
        bytes32 scopeHash = keccak256(bytes(proposal.targetScope));
        if (isForbiddenScope(proposal.targetScope) || !allowedScopes[scopeHash]) {
            return (false, ReasonCodes.REJECTED_AUTHORITY_VIOLATION, bytes32(0), 0);
        }

        // 4. MG-5: anti-replay de proposalId, predecessores superados, transições (incluindo delta zero) e modelId.
        if (consumedProposalIds[proposal.proposalId]) {
            return (false, ReasonCodes.REJECTED_APPROVAL_REPLAY, bytes32(0), 0);
        }
        if (supersededHashes[proposal.modelHashBefore]) {
            return (false, ReasonCodes.REJECTED_APPROVAL_REPLAY, bytes32(0), 0);
        }
        transitionKey = keccak256(abi.encode(proposal.modelHashBefore, proposal.modelHashAfter));
        if (approvedTransitions[transitionKey]) {
            return (false, ReasonCodes.REJECTED_APPROVAL_REPLAY, bytes32(0), 0);
        }
        if (modelRegistry.resolve(proposal.newModelId) != address(0)) {
            return (false, ReasonCodes.REJECTED_APPROVAL_REPLAY, bytes32(0), 0);
        }

        // 5. MG-1: verificação independente da norma L2 via verificador on-chain Stylus (`IL2NormVerifier`).
        bool l2Ok;
        (l2Ok, verifiedDeltaNorm) = l2Verifier.verifyL2Delta(
            proposal.modelHashBefore, proposal.modelHashAfter, proposal.weightsBeforePacked, proposal.weightsAfterPacked
        );
        if (!l2Ok) {
            return (false, ReasonCodes.REJECTED_FALSIFIED_METRICS, bytes32(0), 0);
        }
        uint256 deltaDiff = verifiedDeltaNorm >= proposal.deltaNorm
            ? verifiedDeltaNorm - proposal.deltaNorm
            : proposal.deltaNorm - verifiedDeltaNorm;
        uint256 declaredRecompDiff = verifiedDeltaNorm >= proposal.recomputedDeltaNorm
            ? verifiedDeltaNorm - proposal.recomputedDeltaNorm
            : proposal.recomputedDeltaNorm - verifiedDeltaNorm;
        if (deltaDiff > deltaTolerance || declaredRecompDiff > deltaTolerance) {
            return (false, ReasonCodes.REJECTED_FALSIFIED_METRICS, bytes32(0), verifiedDeltaNorm);
        }

        // 6. MG-4: vínculo criptográfico ao predecessor ativo (`activeModelHash`).
        if (activeModelHash != bytes32(0) && proposal.modelHashBefore != activeModelHash) {
            return (false, ReasonCodes.REJECTED_STALE_PREDECESSOR, bytes32(0), verifiedDeltaNorm);
        }

        // 7. MG-3: contenção individual, cumulativa, razão de orçamento recomputada e esquecimento.
        if (verifiedDeltaNorm > maxDeltaNorm) {
            return (false, ReasonCodes.REJECTED_DELTA_NORM_VIOLATION, bytes32(0), verifiedDeltaNorm);
        }
        uint256 projectedCumulative = cumulativeDeltaNorm + verifiedDeltaNorm;
        if (projectedCumulative > maxCumulativeDeltaNorm) {
            return (false, ReasonCodes.REJECTED_CUMULATIVE_BUDGET_EXCEEDED, bytes32(0), verifiedDeltaNorm);
        }
        uint256 computedBudgetRatio = maxCumulativeDeltaNorm == 0
            ? (projectedCumulative > 0 ? type(uint256).max : 0)
            : (projectedCumulative * FIXED_POINT_SCALE) / maxCumulativeDeltaNorm;
        uint256 effectiveBudgetRatio =
            computedBudgetRatio > proposal.budgetRatio ? computedBudgetRatio : proposal.budgetRatio;
        if (effectiveBudgetRatio > maxBudgetRatio) {
            return (false, ReasonCodes.REJECTED_BUDGET_EXHAUSTED, bytes32(0), verifiedDeltaNorm);
        }
        if (checkScalarForgetting && proposal.forgettingEstimate > maxForgettingTolerance) {
            return (false, ReasonCodes.REJECTED_CATASTROPHIC_FORGETTING_RISK, bytes32(0), verifiedDeltaNorm);
        }

        // 8. Mandato conjunto obrigatório DAODAO + Agents DAO (nunca faz fallback para signatário estático).
        if (!hasValidMandate(proposal.proposalId, proposal.newModelId, proposal.modelHashAfter)) {
            return (false, ReasonCodes.REJECTED_NO_MANDATE, bytes32(0), verifiedDeltaNorm);
        }

        return (true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION, transitionKey, verifiedDeltaNorm);
    }

    function _commitApproval(Proposal calldata proposal, bytes32 transitionKey, uint256 verifiedDeltaNorm)
        private
        returns (GateDecision memory decision)
    {
        cumulativeDeltaNorm += verifiedDeltaNorm;
        consumedProposalIds[proposal.proposalId] = true;
        mandates[proposal.proposalId].consumed = true;
        approvedTransitions[transitionKey] = true;
        if (proposal.modelHashBefore != proposal.modelHashAfter) {
            supersededHashes[proposal.modelHashBefore] = true;
        }
        activeModelHash = proposal.modelHashAfter;

        return _finalize(proposal, true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION, verifiedDeltaNorm);
    }

    function _finalize(Proposal calldata proposal, bool approved, bytes32 status, uint256 verifiedDeltaNorm)
        private
        returns (GateDecision memory decision)
    {
        uint256 sequence = _ledger.length;
        bytes32 scopeHash = keccak256(bytes(proposal.targetScope));
        bytes32 proofHash = keccak256(
            abi.encode(
                policyHash,
                sequence,
                proposal.proposalId,
                proposal.newModelId,
                proposal.newModelAddress,
                scopeHash,
                proposal.modelHashBefore,
                proposal.modelHashAfter,
                verifiedDeltaNorm,
                cumulativeDeltaNorm,
                approved,
                status
            )
        );

        _ledger.push(
            LedgerEntry({
                sequence: sequence,
                proposalId: proposal.proposalId,
                newModelId: proposal.newModelId,
                targetScopeHash: scopeHash,
                modelHashBefore: proposal.modelHashBefore,
                modelHashAfter: proposal.modelHashAfter,
                recomputedDeltaNorm: verifiedDeltaNorm,
                approved: approved,
                status: status,
                proofHash: proofHash
            })
        );

        emit ProposalEvaluated(
            sequence,
            proposal.proposalId,
            proposal.newModelId,
            approved,
            status,
            proposal.modelHashBefore,
            proposal.modelHashAfter,
            verifiedDeltaNorm,
            proofHash
        );

        return GateDecision({
            approved: approved,
            status: status,
            recomputedDeltaNorm: verifiedDeltaNorm,
            modelHashAfter: proposal.modelHashAfter,
            proofHash: proofHash
        });
    }

    function _trimAndLowercase(bytes memory input) private pure returns (bytes memory) {
        uint256 start = 0;
        uint256 end = input.length;

        while (start < end && _isAsciiWhitespace(input[start])) {
            start++;
        }
        while (end > start && _isAsciiWhitespace(input[end - 1])) {
            end--;
        }

        uint256 len = end - start;
        bytes memory out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            bytes1 ch = input[start + i];
            if (ch >= 0x41 && ch <= 0x5A) {
                out[i] = bytes1(uint8(ch) + 32);
            } else {
                out[i] = ch;
            }
        }
        return out;
    }

    function _isAsciiWhitespace(bytes1 ch) private pure returns (bool) {
        return ch == 0x20 || ch == 0x09 || ch == 0x0A || ch == 0x0D;
    }

    function _containsSubstring(bytes memory haystack, bytes memory needle) private pure returns (bool) {
        if (needle.length == 0 || needle.length > haystack.length) {
            return false;
        }
        uint256 limit = haystack.length - needle.length;
        for (uint256 i = 0; i <= limit; i++) {
            bool matched = true;
            for (uint256 j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    matched = false;
                    break;
                }
            }
            if (matched) {
                return true;
            }
        }
        return false;
    }
}
