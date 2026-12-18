// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISeamS6} from "./ISeamS6.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SeamS6AxiomaticCore
/// @notice Núcleo constitucional L7 do Seam S6 com âncora imutável dos 18 invariantes axiomáticos
///         (`formal/constitutional_invariants.json`, `INV-ARKHE-01..18`).
/// @dev Opera estritamente em modo fail-closed: propostas sem decisão de quórum L7 registrada,
///      sob `globalHold`, em `Verdict.HOLD`, em `Verdict.VETOED`, com `quorumDigest == 0` ou com
///      divergência de `constitutionalRoot` são bloqueadas antes de M1 e `IChatModel.chat`.
contract SeamS6AxiomaticCore is ISeamS6 {
    error ZeroAddress();
    error ZeroConstitutionalRoot();
    error ZeroProposalHash();
    error Unauthorized();

    /// @notice Resumo SHA-256 canônico de `formal/constitutional_invariants.json` (`INV-ARKHE-01..18`).
    bytes32 public constant CANONICAL_CONSTITUTIONAL_ROOT =
        0xc5106310c5b7c1320bd88d6a0204aa25107d18bfc0c7b3214cf74aff054edc4e;

    struct QuorumDecision {
        bool recorded;
        Verdict verdict;
        bytes32 constitutionalRoot;
        bytes32 quorumDigest;
        bytes32 reasonCode;
    }

    /// @notice Raiz constitucional imutável ancorada na implantação deste núcleo Seam S6.
    bytes32 public immutable override constitutionalRoot;

    /// @notice Endereço de governança L7 autorizado a registrar decisões de quórum e estado `HOLD`.
    address public governance;

    /// @notice Suspensão global fail-closed (`WARDEN_HOLD`) sobre todas as propostas avaliadas.
    bool public globalHold;

    mapping(bytes32 => QuorumDecision) public decisions;

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event GlobalHoldUpdated(bool held);
    event QuorumDecisionRecorded(
        bytes32 indexed proposalHash,
        Verdict indexed verdict,
        bytes32 constitutionalRoot,
        bytes32 quorumDigest,
        bytes32 reasonCode
    );

    constructor(bytes32 constitutionalRoot_, address governance_) {
        if (constitutionalRoot_ == bytes32(0)) revert ZeroConstitutionalRoot();
        if (governance_ == address(0)) revert ZeroAddress();
        constitutionalRoot = constitutionalRoot_;
        governance = governance_;
        emit GovernanceUpdated(address(0), governance_);
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    /// @notice Transfere a autoridade de governança L7 do núcleo Seam S6.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Ativa ou desativa a suspensão global `WARDEN_HOLD`.
    function setGlobalHold(bool held) external onlyGovernance {
        globalHold = held;
        emit GlobalHoldUpdated(held);
    }

    /// @notice Registra a decisão discreta do quórum L7 para uma proposta específica.
    function recordQuorumDecision(
        bytes32 proposalHash,
        Verdict verdict,
        bytes32 proposalConstitutionalRoot,
        bytes32 quorumDigest,
        bytes32 reasonCode
    ) external onlyGovernance {
        if (proposalHash == bytes32(0)) revert ZeroProposalHash();
        decisions[proposalHash] = QuorumDecision({
            recorded: true,
            verdict: verdict,
            constitutionalRoot: proposalConstitutionalRoot,
            quorumDigest: quorumDigest,
            reasonCode: reasonCode
        });
        emit QuorumDecisionRecorded(proposalHash, verdict, proposalConstitutionalRoot, quorumDigest, reasonCode);
    }

    /// @inheritdoc ISeamS6
    function evaluateSeamS6(bytes32 proposalHash, bytes32, bytes32)
        external
        view
        override
        returns (SeamS6Evaluation memory evaluation)
    {
        if (globalHold) {
            return SeamS6Evaluation({
                allowed: false,
                reasonCode: ReasonCodes.WARDEN_HOLD,
                constitutionalRoot: constitutionalRoot,
                quorumDigest: bytes32(0)
            });
        }

        QuorumDecision memory d = decisions[proposalHash];
        if (!d.recorded) {
            return SeamS6Evaluation({
                allowed: false,
                reasonCode: ReasonCodes.WARDEN_HOLD,
                constitutionalRoot: constitutionalRoot,
                quorumDigest: bytes32(0)
            });
        }

        if (d.constitutionalRoot != constitutionalRoot) {
            return SeamS6Evaluation({
                allowed: false,
                reasonCode: ReasonCodes.REJECTED_AXIOMATIC_INVARIANT,
                constitutionalRoot: d.constitutionalRoot,
                quorumDigest: d.quorumDigest
            });
        }

        if (d.verdict == Verdict.HOLD) {
            return SeamS6Evaluation({
                allowed: false,
                reasonCode: ReasonCodes.WARDEN_HOLD,
                constitutionalRoot: constitutionalRoot,
                quorumDigest: d.quorumDigest
            });
        }

        if (d.verdict == Verdict.VETOED) {
            bytes32 code = d.reasonCode == bytes32(0) ? ReasonCodes.REJECTED_AXIOMATIC_INVARIANT : d.reasonCode;
            return SeamS6Evaluation({
                allowed: false, reasonCode: code, constitutionalRoot: constitutionalRoot, quorumDigest: d.quorumDigest
            });
        }

        if (d.quorumDigest == bytes32(0)) {
            return SeamS6Evaluation({
                allowed: false,
                reasonCode: ReasonCodes.REJECTED_AXIOMATIC_INVARIANT,
                constitutionalRoot: constitutionalRoot,
                quorumDigest: bytes32(0)
            });
        }

        return SeamS6Evaluation({
            allowed: true,
            reasonCode: ReasonCodes.APPROVED,
            constitutionalRoot: constitutionalRoot,
            quorumDigest: d.quorumDigest
        });
    }
}
