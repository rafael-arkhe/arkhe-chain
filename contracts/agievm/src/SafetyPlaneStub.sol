// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISafetyPlane} from "./ISafetyPlane.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title SafetyPlaneStub
/// @notice Stub explícito do plano de segurança do AGIEVM Stage 0.
/// @dev Aprova ações por padrão; expõe controles restritos ao deployer para simular vetos em testes.
contract SafetyPlaneStub is ISafetyPlane {
    error Unauthorized();

    event VetoAllUpdated(bool vetoed);
    event ProposalVetoUpdated(bytes32 indexed proposalHash, bool vetoed);
    event ModelVetoUpdated(bytes32 indexed modelId, bool vetoed);

    /// @notice Declaração explícita de que este contrato é um stub do Stage 0.
    bool public constant IS_STAGE0_STUB = true;

    address public immutable deployer;
    bool public vetoAll;
    mapping(bytes32 => bool) public vetoedProposal;
    mapping(bytes32 => bool) public vetoedModel;

    constructor() {
        deployer = msg.sender;
    }

    modifier onlyDeployer() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    /// @notice Ativa ou desativa veto global para testes do Stage 0.
    function setVetoAll(bool veto) external onlyDeployer {
        vetoAll = veto;
        emit VetoAllUpdated(veto);
    }

    /// @notice Ativa ou desativa veto para uma proposta específica em testes do Stage 0.
    function setProposalVeto(bytes32 proposalHash, bool veto) external onlyDeployer {
        vetoedProposal[proposalHash] = veto;
        emit ProposalVetoUpdated(proposalHash, veto);
    }

    /// @notice Ativa ou desativa veto para um modelId específico em testes do Stage 0.
    function setModelVeto(bytes32 modelId, bool veto) external onlyDeployer {
        vetoedModel[modelId] = veto;
        emit ModelVetoUpdated(modelId, veto);
    }

    /// @inheritdoc ISafetyPlane
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        public
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        if (vetoAll || vetoedProposal[proposalHash] || vetoedModel[modelId]) {
            return (false, ReasonCodes.REJECTED_SAFETY_PLANE);
        }
        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ISafetyPlane
    function evaluateAction(bytes32 proposalHash, bytes32 modelId, bytes32)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        return isActionAllowed(proposalHash, modelId);
    }
}
