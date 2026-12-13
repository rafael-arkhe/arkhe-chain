// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title MetacognitiveGateAdapter
/// @notice Adaptador on-chain de governança de transições do ModelRegistry via atestação Ed25519 (Stage 2).
/// @dev Mantém a avaliação f64 completa do MetacognitiveGate fora da cadeia e verifica on-chain,
///      por meio do verificador Arbitrum Stylus Ed25519 (ISignatureVerifier), a assinatura do
///      sidecar autorizado sobre um digest separado por domínio que vincula proposalId,
///      encadeamento de predecessor (modelHashBefore -> modelHashAfter), modelAddress e proofHash.
contract MetacognitiveGateAdapter {
    error ZeroAddress();
    error ZeroSidecarPubkey();
    error InvalidAttestationField();
    error ProposalAlreadyConsumed(bytes32 proposalId);
    error PredecessorMismatch(bytes32 expectedModelId, bytes32 providedModelId);
    error InvalidAttestationSignature(bytes32 reasonCode);

    struct GateAttestation {
        bytes32 proposalId;
        bytes32 modelHashBefore;
        bytes32 modelHashAfter;
        address modelAddress;
        bytes32 proofHash;
    }

    event ModelTransitionCommitted(
        bytes32 indexed proposalId,
        bytes32 indexed modelHashBefore,
        bytes32 indexed modelHashAfter,
        address modelAddress,
        bytes32 proofHash,
        bytes32 attestationDigest
    );

    bytes32 public constant ATTESTATION_DOMAIN =
        keccak256("ARKHE:METACOGNITIVE_GATE:ATTESTATION:v1\x00");

    ISignatureVerifier public immutable ed25519Verifier;
    ModelRegistry public immutable modelRegistry;
    bytes32 public immutable sidecarPubkey;

    mapping(bytes32 => bool) public consumedProposals;
    bytes32 public lastProofHash;

    constructor(
        ISignatureVerifier ed25519Verifier_,
        ModelRegistry modelRegistry_,
        bytes32 sidecarPubkey_
    ) {
        if (address(ed25519Verifier_) == address(0) || address(modelRegistry_) == address(0)) {
            revert ZeroAddress();
        }
        if (sidecarPubkey_ == bytes32(0)) {
            revert ZeroSidecarPubkey();
        }
        ed25519Verifier = ed25519Verifier_;
        modelRegistry = modelRegistry_;
        sidecarPubkey = sidecarPubkey_;
    }

    /// @notice Calcula o digest canônico separado por domínio para atestação Ed25519 do sidecar.
    function computeAttestationDigest(GateAttestation calldata att) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                ATTESTATION_DOMAIN,
                block.chainid,
                address(this),
                address(modelRegistry),
                att.proposalId,
                att.modelHashBefore,
                att.modelHashAfter,
                att.modelAddress,
                att.proofHash
            )
        );
    }

    /// @notice Verifica a atestação Ed25519 e registra a nova versão no ModelRegistry (append-only).
    /// @dev Rejeita propostas repetidas, predecessores divergentes e assinaturas inválidas antes
    ///      de invocar ModelRegistry.registerModel().
    function commitTransition(GateAttestation calldata att, bytes calldata signature)
        external
        returns (bytes32 attestationDigest)
    {
        if (
            att.proposalId == bytes32(0) || att.modelHashAfter == bytes32(0)
                || att.modelAddress == address(0) || att.proofHash == bytes32(0)
                || att.modelHashAfter == att.modelHashBefore
        ) {
            revert InvalidAttestationField();
        }

        if (consumedProposals[att.proposalId]) {
            revert ProposalAlreadyConsumed(att.proposalId);
        }

        bytes32 currentActive = modelRegistry.activeModelId();
        if (att.modelHashBefore != currentActive) {
            revert PredecessorMismatch(currentActive, att.modelHashBefore);
        }

        if (signature.length != 64) {
            revert InvalidAttestationSignature(ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        attestationDigest = computeAttestationDigest(att);
        (bool valid, bytes32 reasonCode) = ed25519Verifier.verify(
            attestationDigest,
            signature,
            abi.encodePacked(sidecarPubkey),
            ReasonCodes.SCHEME_ED25519
        );
        if (!valid || reasonCode != ReasonCodes.APPROVED) {
            revert InvalidAttestationSignature(reasonCode);
        }

        consumedProposals[att.proposalId] = true;
        lastProofHash = att.proofHash;

        emit ModelTransitionCommitted(
            att.proposalId,
            att.modelHashBefore,
            att.modelHashAfter,
            att.modelAddress,
            att.proofHash,
            attestationDigest
        );

        modelRegistry.registerModel(att.modelHashAfter, att.modelAddress);
    }
}
