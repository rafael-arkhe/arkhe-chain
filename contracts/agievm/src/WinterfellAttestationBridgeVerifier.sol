// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";
import {IWinterfellAttestationBridgeVerifier, IWinterfellStarkVerifier} from "./IWinterfellStarkVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title WinterfellAttestationBridgeVerifier
/// @notice Verificador de ponte de atestação cross-chain compatível com `IWinterfellStarkVerifier`
///         (`minSecurityBits >= 96`, `pinnedImageId`), validando um compromisso `bytes32` assinado
///         via EIP-712 por um quórum de atestadores distintos da cadeia de origem (Juno/CosmWasm
///         `proof-scheme-router`, que executa `winter-verifier-0.13`), com TTL fail-closed.
/// @dev Não duplica lógica STARK em Solidity. O esquema `FN-DSA` permanece explicitamente adiado
///      (`FN_DSA_DEFERRED == true`), aceitando apenas `ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH`.
contract WinterfellAttestationBridgeVerifier is IWinterfellAttestationBridgeVerifier {
    /// @notice Declaração explícita de que o esquema `FN-DSA` permanece adiado nesta ponte.
    bool public constant override FN_DSA_DEFERRED = true;

    /// @notice Piso mínimo obrigatório de bits de segurança conjecturados (paridade com CosmWasm `verifiers.rs`).
    uint32 public constant MIN_SECURITY_BITS = 96;

    /// @notice Tamanho do cabeçalho canônico Winterfell (`32` bytes `imageId` + `16` bytes `finalState`).
    uint256 public constant MIN_WINTERFELL_ENVELOPE_BYTES = 48;

    /// @notice Nome de domínio EIP-712 canônico.
    string public constant EIP712_NAME = "ArkheWinterfellAttestationBridge";

    /// @notice Versão de domínio EIP-712 canônica.
    string public constant EIP712_VERSION = "1";

    /// @notice Typehash do domínio EIP-712.
    bytes32 public constant EIP712_DOMAIN_TYPEHASH =
        keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)");

    /// @notice Typehash do compromisso `bytes32` que vincula esquema, imagem, piso de segurança,
    ///         estado final, entradas públicas e hash da prova verificada na cadeia de origem.
    bytes32 public constant COMMITMENT_TYPEHASH = keccak256(
        "WinterfellProofCommitment(bytes32 proofSchemeId,bytes32 pinnedImageId,uint32 minSecurityBits,bytes16 finalState,bytes32 publicInputsHash,bytes32 sourceProofHash)"
    );

    /// @notice Typehash da estrutura EIP-712 assinada pelo quórum cross-chain.
    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "WinterfellBridgeAttestation(bytes32 commitment,bytes32 sourceChainId,uint64 attestedAt,uint64 expiresAt)"
    );

    bytes32 private constant _NAME_HASH = keccak256(bytes(EIP712_NAME));
    bytes32 private constant _VERSION_HASH = keccak256(bytes(EIP712_VERSION));

    error Unauthorized();
    error ZeroAddress();
    error InvalidStarkParameters();
    error InvalidSourceChainId();
    error InvalidQuorumThreshold();
    error InvalidTtl();
    error DuplicateAttestor();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event AttestorUpdated(address indexed attestor, bool active);
    event QuorumThresholdUpdated(uint256 previousThreshold, uint256 newThreshold);
    event MaxAttestationTtlUpdated(uint64 previousTtlSecs, uint64 newTtlSecs);

    /// @notice Autoridade de governança responsável por gerenciar o quórum e o TTL.
    address public governance;

    /// @inheritdoc IWinterfellStarkVerifier
    bytes32 public immutable override pinnedImageId;

    /// @inheritdoc IWinterfellStarkVerifier
    uint32 public immutable override minSecurityBits;

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    bytes32 public immutable override sourceChainId;

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    uint256 public override quorumThreshold;

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    uint64 public override maxAttestationTtlSecs;

    /// @notice Quantidade de atestadores ativos no conjunto do quórum.
    uint256 public activeAttestorCount;

    mapping(address => bool) private _attestors;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(
        address governance_,
        bytes32 pinnedImageId_,
        uint32 minSecurityBits_,
        bytes32 sourceChainId_,
        uint64 maxAttestationTtlSecs_,
        address[] memory initialAttestors,
        uint256 quorumThreshold_
    ) {
        if (governance_ == address(0)) revert ZeroAddress();
        if (pinnedImageId_ == bytes32(0) || minSecurityBits_ < MIN_SECURITY_BITS) {
            revert InvalidStarkParameters();
        }
        if (sourceChainId_ == bytes32(0)) revert InvalidSourceChainId();
        if (maxAttestationTtlSecs_ == 0) revert InvalidTtl();

        uint256 count = initialAttestors.length;
        for (uint256 i = 0; i < count; i++) {
            address attestor = initialAttestors[i];
            if (attestor == address(0)) revert ZeroAddress();
            if (_attestors[attestor]) revert DuplicateAttestor();
            _attestors[attestor] = true;
            emit AttestorUpdated(attestor, true);
        }

        if (quorumThreshold_ == 0 || quorumThreshold_ > count) {
            revert InvalidQuorumThreshold();
        }

        governance = governance_;
        pinnedImageId = pinnedImageId_;
        minSecurityBits = minSecurityBits_;
        sourceChainId = sourceChainId_;
        maxAttestationTtlSecs = maxAttestationTtlSecs_;
        activeAttestorCount = count;
        quorumThreshold = quorumThreshold_;

        emit QuorumThresholdUpdated(0, quorumThreshold_);
        emit MaxAttestationTtlUpdated(0, maxAttestationTtlSecs_);
    }

    /// @notice Transfere a autoridade de governança do verificador de ponte.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Ativa ou revoga um atestador do quórum cross-chain em modo fail-closed.
    function setAttestor(address attestor, bool active) external onlyGovernance {
        if (attestor == address(0)) revert ZeroAddress();
        bool current = _attestors[attestor];
        if (current == active) {
            return;
        }
        if (active) {
            _attestors[attestor] = true;
            activeAttestorCount += 1;
        } else {
            if (activeAttestorCount - 1 < quorumThreshold) {
                revert InvalidQuorumThreshold();
            }
            _attestors[attestor] = false;
            activeAttestorCount -= 1;
        }
        emit AttestorUpdated(attestor, active);
    }

    /// @notice Atualiza o limiar mínimo de assinaturas distintas exigido do quórum.
    function setQuorumThreshold(uint256 newThreshold) external onlyGovernance {
        if (newThreshold == 0 || newThreshold > activeAttestorCount) {
            revert InvalidQuorumThreshold();
        }
        uint256 previous = quorumThreshold;
        quorumThreshold = newThreshold;
        emit QuorumThresholdUpdated(previous, newThreshold);
    }

    /// @notice Atualiza o TTL máximo (em segundos) aceito para atestações cross-chain.
    function setMaxAttestationTtlSecs(uint64 newMaxTtlSecs) external onlyGovernance {
        if (newMaxTtlSecs == 0) revert InvalidTtl();
        uint64 previous = maxAttestationTtlSecs;
        maxAttestationTtlSecs = newMaxTtlSecs;
        emit MaxAttestationTtlUpdated(previous, newMaxTtlSecs);
    }

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    function isAttestor(address account) external view override returns (bool) {
        return _attestors[account];
    }

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    function domainSeparator() public view override returns (bytes32) {
        return keccak256(abi.encode(EIP712_DOMAIN_TYPEHASH, _NAME_HASH, _VERSION_HASH, block.chainid, address(this)));
    }

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    function computeProofCommitment(
        bytes32 proofSchemeId,
        bytes16 finalState,
        bytes32[] calldata publicInputs,
        bytes32 sourceProofHash
    ) public view override returns (bytes32) {
        return keccak256(
            abi.encode(
                COMMITMENT_TYPEHASH,
                proofSchemeId,
                pinnedImageId,
                minSecurityBits,
                finalState,
                keccak256(abi.encode(publicInputs)),
                sourceProofHash
            )
        );
    }

    /// @inheritdoc IWinterfellAttestationBridgeVerifier
    function computeAttestationDigest(bytes32 commitment, bytes32 sourceChainId_, uint64 attestedAt, uint64 expiresAt)
        public
        view
        override
        returns (bytes32)
    {
        bytes32 structHash =
            keccak256(abi.encode(ATTESTATION_TYPEHASH, commitment, sourceChainId_, attestedAt, expiresAt));
        return MessageHashUtils.toTypedDataHash(domainSeparator(), structHash);
    }

    /// @notice Decodifica o payload ABI de `WinterfellBridgeAttestation` (usado internamente via `try/catch`
    ///         para garantir retorno fail-closed sem revert em payloads malformados).
    function decodeAttestation(bytes calldata encoded) external pure returns (WinterfellBridgeAttestation memory) {
        return abi.decode(encoded, (WinterfellBridgeAttestation));
    }

    /// @inheritdoc IProofSchemeVerifier
    function verifyProofEnvelope(bytes32 proofSchemeId, bytes calldata proofEnvelope, bytes32[] calldata publicInputs)
        external
        view
        override
        returns (bool valid, bytes32 reasonCode)
    {
        if (proofSchemeId != ReasonCodes.PROOF_SCHEME_PQ_STARK_HASH) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_PROOF_SCHEME);
        }

        if (proofEnvelope.length <= MIN_WINTERFELL_ENVELOPE_BYTES || publicInputs.length != 2) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (quorumThreshold == 0 || activeAttestorCount < quorumThreshold) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (bytes32(proofEnvelope[0:32]) != pinnedImageId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes16 finalState = bytes16(proofEnvelope[32:48]);

        WinterfellBridgeAttestation memory att;
        try this.decodeAttestation(proofEnvelope[48:]) returns (WinterfellBridgeAttestation memory decoded) {
            att = decoded;
        } catch {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (att.sourceProofHash == bytes32(0) || att.sourceChainId != sourceChainId) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        if (!_isWithinTtl(att.attestedAt, att.expiresAt)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 expectedCommitment =
            computeProofCommitment(proofSchemeId, finalState, publicInputs, att.sourceProofHash);
        if (att.commitment == bytes32(0) || att.commitment != expectedCommitment) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        bytes32 digest = computeAttestationDigest(att.commitment, att.sourceChainId, att.attestedAt, att.expiresAt);
        if (!_verifyQuorumSignatures(digest, att.signatures)) {
            return (false, ReasonCodes.REJECTED_INVALID_PROOF);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _isWithinTtl(uint64 attestedAt, uint64 expiresAt) internal view returns (bool) {
        if (attestedAt == 0 || expiresAt <= attestedAt) {
            return false;
        }
        if (expiresAt - attestedAt > maxAttestationTtlSecs) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (attestedAt > block.timestamp || block.timestamp >= expiresAt) {
            return false;
        }
        // forge-lint: disable-next-line(block-timestamp)
        if (block.timestamp - attestedAt > maxAttestationTtlSecs) {
            return false;
        }
        return true;
    }

    function _verifyQuorumSignatures(bytes32 digest, bytes[] memory signatures) internal view returns (bool) {
        uint256 sigCount = signatures.length;
        uint256 required = quorumThreshold;
        if (sigCount < required) {
            return false;
        }

        address[] memory seen = new address[](sigCount);
        uint256 validSigners = 0;

        for (uint256 i = 0; i < sigCount; i++) {
            bytes memory sig = signatures[i];
            if (sig.length != 65) {
                return false;
            }
            uint8 v = uint8(sig[64]);
            if (v != 27 && v != 28) {
                return false;
            }
            (address recovered, ECDSA.RecoverError err,) = ECDSA.tryRecover(digest, sig);
            if (err != ECDSA.RecoverError.NoError || !_attestors[recovered]) {
                return false;
            }
            for (uint256 j = 0; j < validSigners; j++) {
                if (seen[j] == recovered) {
                    return false;
                }
            }
            seen[validSigners] = recovered;
            validSigners += 1;
        }

        return validSigners >= required;
    }
}
