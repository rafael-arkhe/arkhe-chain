// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title MetacognitiveGate
/// @notice Portão metacognitivo on-chain em ponto fixo (escala 1e6) aplicando invariantes MG-1 a MG-7
///         com autenticação Ed25519 delegada ao verificador isolado em Arbitrum Stylus.
contract MetacognitiveGate {
    error ZeroAddress();
    error Unauthorized();
    error AlreadyRetired();
    error EmptyAllowedScopes();
    error ForbiddenScope(string scope);
    error InvalidSignerPubkey();
    error EmptyAuthorizedSigners();

    uint256 public constant FIXED_POINT_SCALE = 1_000_000;
    bytes32 public constant DOMAIN_SEPARATOR_TAG = keccak256("ARKHE_METACOGNITIVE_GATE_V1");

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

    event GateRetired(address indexed retiredBy, address indexed replacementBridge);

    address public immutable deployer;
    ISignatureVerifier public immutable ed25519Verifier;
    ModelRegistry public immutable modelRegistry;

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

    LedgerEntry[] private _ledger;

    constructor(
        ISignatureVerifier ed25519Verifier_,
        ModelRegistry modelRegistry_,
        GatePolicy memory policy_,
        string[] memory allowedScopes_,
        bytes[] memory authorizedSignerPubkeys_,
        bytes32 initialModelHash_
    ) {
        if (address(ed25519Verifier_) == address(0) || address(modelRegistry_) == address(0)) {
            revert ZeroAddress();
        }
        if (allowedScopes_.length == 0) {
            revert EmptyAllowedScopes();
        }
        if (authorizedSignerPubkeys_.length == 0) {
            revert EmptyAuthorizedSigners();
        }

        deployer = msg.sender;
        ed25519Verifier = ed25519Verifier_;
        modelRegistry = modelRegistry_;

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
                keccak256(bytes(proposal.targetScope))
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

    /// @notice Congela permanentemente o caminho legado EVM do MetacognitiveGate quando a ponte `uni-7` é vinculada.
    function retire(address replacementBridge_) external {
        if (msg.sender != deployer && msg.sender != address(modelRegistry)) {
            revert Unauthorized();
        }
        if (replacementBridge_ == address(0)) revert ZeroAddress();
        if (retired) revert AlreadyRetired();

        retired = true;
        replacementBridge = replacementBridge_;
        emit GateRetired(msg.sender, replacementBridge_);
    }

    /// @notice Avalia uma proposta assinada em Ed25519 aplicando MG-1 a MG-7 em modo fail-closed.
    /// @dev Em caso de aprovação, anexa a nova versão no `ModelRegistry` e avança `activeModelId`.
    function evaluateAndRegister(
        Proposal calldata proposal,
        bytes calldata signature,
        bytes calldata pubkey
    ) external returns (GateDecision memory decision) {
        // 0. Caminho legado congelado após vinculação da ponte CosmWasm `uni-7`.
        if (retired) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_NO_MANDATE);
        }

        // 1. Autenticação do signatário autorizado + verificação Ed25519 via Stylus.
        if (pubkey.length != 32 || !authorizedSigners[keccak256(pubkey)]) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_UNAUTHORIZED_SIGNER);
        }

        bytes32 digest = computeProposalDigest(proposal);
        (bool validSig, bytes32 verifyReason) =
            ed25519Verifier.verify(digest, signature, pubkey, ReasonCodes.SCHEME_ED25519);
        if (!validSig) {
            return _finalize(proposal, false, verifyReason);
        }

        // 2. MG-2: validação estrita de identificadores e endereços não nulos.
        if (
            proposal.proposalId == bytes32(0) || proposal.newModelId == bytes32(0)
                || proposal.newModelAddress == address(0) || proposal.modelHashBefore == bytes32(0)
                || proposal.modelHashAfter == bytes32(0) || bytes(proposal.targetScope).length == 0
        ) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_INVALID_METRICS);
        }

        // 3. MG-6: validação de escopo permitido e bloqueio de escopos proibidos.
        bytes32 scopeHash = keccak256(bytes(proposal.targetScope));
        if (isForbiddenScope(proposal.targetScope) || !allowedScopes[scopeHash]) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_AUTHORITY_VIOLATION);
        }

        // 4. MG-5: anti-replay de proposalId, predecessores superados, transições e modelId.
        if (consumedProposalIds[proposal.proposalId]) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_APPROVAL_REPLAY);
        }
        if (supersededHashes[proposal.modelHashBefore]) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_APPROVAL_REPLAY);
        }
        bytes32 transitionKey = keccak256(abi.encode(proposal.modelHashBefore, proposal.modelHashAfter));
        if (
            proposal.modelHashBefore != proposal.modelHashAfter
                && approvedTransitions[transitionKey]
        ) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_APPROVAL_REPLAY);
        }
        if (modelRegistry.resolve(proposal.newModelId) != address(0)) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_APPROVAL_REPLAY);
        }

        // 5. MG-1: consistência entre deltaNorm declarado e recomputado dentro da tolerância.
        uint256 deltaDiff = proposal.recomputedDeltaNorm >= proposal.deltaNorm
            ? proposal.recomputedDeltaNorm - proposal.deltaNorm
            : proposal.deltaNorm - proposal.recomputedDeltaNorm;
        if (deltaDiff > deltaTolerance) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_FALSIFIED_METRICS);
        }

        // 6. MG-4: vínculo criptográfico ao predecessor ativo (`activeModelHash`).
        if (activeModelHash != bytes32(0) && proposal.modelHashBefore != activeModelHash) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_STALE_PREDECESSOR);
        }

        // 7. MG-3: contenção individual e cumulativa de deltaNorm, orçamento e esquecimento.
        if (proposal.recomputedDeltaNorm > maxDeltaNorm) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_DELTA_NORM_VIOLATION);
        }
        if (proposal.budgetRatio > maxBudgetRatio) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_BUDGET_EXHAUSTED);
        }
        if (proposal.forgettingEstimate > maxForgettingTolerance) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_CATASTROPHIC_FORGETTING_RISK);
        }
        if (cumulativeDeltaNorm + proposal.recomputedDeltaNorm > maxCumulativeDeltaNorm) {
            return _finalize(proposal, false, ReasonCodes.REJECTED_CUMULATIVE_BUDGET_EXCEEDED);
        }

        // 8. Aprovação: atualiza estado anti-replay, sela no ledger (MG-7) e registra no ModelRegistry.
        cumulativeDeltaNorm += proposal.recomputedDeltaNorm;
        consumedProposalIds[proposal.proposalId] = true;
        if (proposal.modelHashBefore != proposal.modelHashAfter) {
            supersededHashes[proposal.modelHashBefore] = true;
            approvedTransitions[transitionKey] = true;
        }
        activeModelHash = proposal.modelHashAfter;

        decision = _finalize(proposal, true, ReasonCodes.AUTHORIZED_FOR_INTEGRATION);
        modelRegistry.registerModel(proposal.newModelId, proposal.newModelAddress);
        return decision;
    }

    function _finalize(Proposal calldata proposal, bool approved, bytes32 status)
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
                proposal.recomputedDeltaNorm,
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
                recomputedDeltaNorm: proposal.recomputedDeltaNorm,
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
            proposal.recomputedDeltaNorm,
            proofHash
        );

        return GateDecision({
            approved: approved,
            status: status,
            recomputedDeltaNorm: proposal.recomputedDeltaNorm,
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

    function _containsSubstring(bytes memory haystack, bytes memory needle)
        private
        pure
        returns (bool)
    {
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
