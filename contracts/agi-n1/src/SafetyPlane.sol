// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ISignatureVerifier} from "@agievm/ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title ISafetyPlaneGate
/// @notice Interface de avaliação fail-closed do plano de segurança (G1) consumida pelo ActionGate AGI-N1.
interface ISafetyPlaneGate {
    function isActionAllowed(bytes32 proposalHash, bytes32 modelId)
        external
        view
        returns (bool allowed, bytes32 reasonCode);
}

/// @title SafetyPlane
/// @notice Plano de segurança on-chain do AGI-N1 com veto criptograficamente assinado e irreversível (`SAFETY_VETO`).
/// @dev Reutiliza `ISignatureVerifier` de `contracts/agievm/src/ISignatureVerifier.sol` sem duplicar Solidity.
///      Um `SAFETY_VETO` registrado para `proposalHash` é permanente e não-sobrescrevível: nenhuma função
///      administrativa ou de guardião pode remover, limpar ou sobrescrever um veto gravado.
contract SafetyPlane is ISafetyPlaneGate {
    error Unauthorized();
    error ZeroAddress();
    error InvalidProposalHash();
    error UnauthorizedGuardian(address guardian);
    error SafetyVetoAlreadyRecorded(bytes32 proposalHash);
    error InvalidVetoSignature(bytes32 reasonCode);

    struct VetoRecord {
        bool vetoed;
        bytes32 reasonCode;
        address guardian;
        bytes32 vetoDigest;
        bytes32 signatureScheme;
        bytes signature;
        uint256 recordedAt;
    }

    event GuardianUpdated(address indexed guardian, bool enabled);
    event SafetyVetoRecorded(
        bytes32 indexed proposalHash,
        address indexed guardian,
        bytes32 indexed reasonCode,
        bytes32 vetoDigest,
        bytes32 signatureScheme
    );

    address public immutable admin;
    ISignatureVerifier public immutable signatureVerifier;

    mapping(address => bool) public guardians;
    mapping(bytes32 => VetoRecord) private _vetos;

    constructor(ISignatureVerifier signatureVerifier_, address initialGuardian) {
        if (address(signatureVerifier_) == address(0) || initialGuardian == address(0)) {
            revert ZeroAddress();
        }
        admin = msg.sender;
        signatureVerifier = signatureVerifier_;
        guardians[initialGuardian] = true;
        emit GuardianUpdated(initialGuardian, true);
    }

    modifier onlyAdmin() {
        if (msg.sender != admin) revert Unauthorized();
        _;
    }

    /// @notice Autoriza ou revoga um guardião para assinar novos vetos.
    /// @dev Revogar um guardião nunca remove nem invalida vetos `SAFETY_VETO` já gravados.
    function setGuardian(address guardian, bool enabled) external onlyAdmin {
        if (guardian == address(0)) revert ZeroAddress();
        guardians[guardian] = enabled;
        emit GuardianUpdated(guardian, enabled);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de `SAFETY_VETO`.
    function computeVetoDigest(bytes32 proposalHash) public view returns (bytes32) {
        return keccak256(abi.encode("AGI_N1_SAFETY_VETO", block.chainid, address(this), proposalHash));
    }

    /// @notice Registra um `SAFETY_VETO` permanente e não-sobrescrevível para `proposalHash` com assinatura de guardião.
    function recordSafetyVeto(
        bytes32 proposalHash,
        address guardian,
        bytes calldata signature,
        bytes32 signatureScheme
    ) external {
        if (proposalHash == bytes32(0)) revert InvalidProposalHash();
        if (guardian == address(0) || !guardians[guardian]) {
            revert UnauthorizedGuardian(guardian);
        }
        if (_vetos[proposalHash].vetoed) {
            revert SafetyVetoAlreadyRecorded(proposalHash);
        }

        bytes32 vetoDigest = computeVetoDigest(proposalHash);
        (bool valid, bytes32 verifyReason) = signatureVerifier.verify(
            vetoDigest, signature, abi.encodePacked(guardian), signatureScheme
        );
        if (!valid || verifyReason != ReasonCodes.APPROVED) {
            revert InvalidVetoSignature(verifyReason);
        }

        _vetos[proposalHash] = VetoRecord({
            vetoed: true,
            reasonCode: ReasonCodes.SAFETY_VETO,
            guardian: guardian,
            vetoDigest: vetoDigest,
            signatureScheme: signatureScheme,
            signature: signature,
            recordedAt: block.timestamp
        });

        // A verificação em signatureVerifier.verify é somente-leitura (view) e o estado permanente
        // de _vetos[proposalHash] já foi gravado antes da emissão do evento.
        // forge-lint: disable-next-line(reentrancy-events)
        emit SafetyVetoRecorded(
            proposalHash, guardian, ReasonCodes.SAFETY_VETO, vetoDigest, signatureScheme
        );
    }

    /// @notice Retorna true se `proposalHash` possui um `SAFETY_VETO` permanente gravado.
    function isVetoed(bytes32 proposalHash) external view returns (bool) {
        return _vetos[proposalHash].vetoed;
    }

    /// @notice Retorna o registro completo do veto gravado para `proposalHash`.
    function getVeto(bytes32 proposalHash) external view returns (VetoRecord memory) {
        return _vetos[proposalHash];
    }

    /// @inheritdoc ISafetyPlaneGate
    function isActionAllowed(bytes32 proposalHash, bytes32)
        external
        view
        override
        returns (bool allowed, bytes32 reasonCode)
    {
        if (_vetos[proposalHash].vetoed) {
            return (false, ReasonCodes.SAFETY_VETO);
        }
        return (true, ReasonCodes.APPROVED);
    }
}
