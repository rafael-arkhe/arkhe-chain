// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {ITeeAttestationVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title WavsSgxTeeVerifier
/// @notice Verificador on-chain de co-atestação TEE WAVS/SGX/TDX vinculada por domínio.
/// @dev Exige medição de enclave fixada (`mrEnclave` / `MRTD`), janela de frescor (`maxAgeSecs`),
///      vínculo exato de `reportData` com `(proofSchemeId, actionDigest, proofDigest)` e
///      assinatura ECDSA low-`s` emitida por um atestador WAVS/SGX autorizado.
contract WavsSgxTeeVerifier is ITeeAttestationVerifier {
    error Unauthorized();
    error ZeroAddress();
    error InvalidMeasurement();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event EnclaveMeasurementPinned(bytes32 indexed measurement, bool allowed);
    event AttestorAuthorized(address indexed attestor, bool authorized);
    event MaxAttestationAgeUpdated(uint64 previousAge, uint64 newAge);

    /// @notice Prefixo normativo de separação de domínio compartilhado com `arkhe-tee` e CosmWasm.
    bytes public constant CO_ATTESTATION_DOMAIN_V2 = "ARKHE-TEE-COATTEST-V2";

    /// @notice Resumo SHA-256 pré-computado de `"ARKHE-TEE-COATTEST-V2"` usado na assinatura do atestador WAVS/SGX.
    bytes32 public constant TEE_CO_ATTESTATION_DOMAIN =
        0x893e2a0bb8e278943489fd146e4cbb9c64a3be789373d58c2f8cadd41317342f;

    bytes32 internal constant SCHEME_ID_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");
    bytes32 internal constant SCHEME_ID_BLS12_381_GROTH16 =
        keccak256("PROOF_SCHEME_BLS12_381_GROTH16");
    bytes32 internal constant SCHEME_ID_PQ_STARK_HASH = keccak256("PROOF_SCHEME_PQ_STARK_HASH");
    bytes32 internal constant SCHEME_ID_BN254_GROTH16_TEE_V1 =
        keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    address public governance;
    uint64 public maxAttestationAgeSecs;

    mapping(bytes32 => bool) public pinnedMeasurements;
    mapping(address => bool) public authorizedAttestors;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, uint64 maxAttestationAgeSecs_) {
        if (governance_ == address(0)) revert ZeroAddress();
        governance = governance_;
        maxAttestationAgeSecs = maxAttestationAgeSecs_ == 0 ? 3600 : maxAttestationAgeSecs_;
    }

    function setPinnedMeasurement(bytes32 measurement, bool allowed) external onlyGovernance {
        if (measurement == bytes32(0)) revert InvalidMeasurement();
        pinnedMeasurements[measurement] = allowed;
        emit EnclaveMeasurementPinned(measurement, allowed);
    }

    function setAuthorizedAttestor(address attestor, bool authorized) external onlyGovernance {
        if (attestor == address(0)) revert ZeroAddress();
        authorizedAttestors[attestor] = authorized;
        emit AttestorAuthorized(attestor, authorized);
    }

    function setMaxAttestationAgeSecs(uint64 newMaxAgeSecs) external onlyGovernance {
        uint64 previous = maxAttestationAgeSecs;
        maxAttestationAgeSecs = newMaxAgeSecs;
        emit MaxAttestationAgeUpdated(previous, newMaxAgeSecs);
    }

    /// @notice Resolve o marcador textual canônico (`scheme_tag`) para IDs de esquema conhecidos,
    ///         preservando paridade byte-a-byte com `arkhe-tee` e CosmWasm `proof-scheme-router`.
    function _canonicalSchemeTag(bytes32 proofSchemeId) internal pure returns (bytes memory) {
        if (proofSchemeId == SCHEME_ID_BN254_GROTH16) {
            return bytes("PROOF_SCHEME_BN254_GROTH16");
        }
        if (proofSchemeId == SCHEME_ID_BLS12_381_GROTH16) {
            return bytes("PROOF_SCHEME_BLS12_381_GROTH16");
        }
        if (proofSchemeId == SCHEME_ID_PQ_STARK_HASH) {
            return bytes("PROOF_SCHEME_PQ_STARK_HASH");
        }
        if (proofSchemeId == SCHEME_ID_BN254_GROTH16_TEE_V1) {
            return bytes("PROOF_SCHEME_BN254_GROTH16_TEE_V1");
        }
        return abi.encodePacked(proofSchemeId);
    }

    /// @notice Calcula os primeiros 32 bytes do `report_data` V2 usando o pré-compilado nativo `sha256`:
    ///         `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_tag || action_digest || proof_digest)`.
    function computeReportDataDigest(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest
    ) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(
                CO_ATTESTATION_DOMAIN_V2,
                _canonicalSchemeTag(proofSchemeId),
                actionDigest,
                proofDigest
            )
        );
    }

    /// @notice Calcula os primeiros 32 bytes do `report_data` V2 diretamente a partir de uma tag textual.
    function computeReportDataDigestByTag(
        string calldata schemeTag,
        bytes32 actionDigest,
        bytes32 proofDigest
    ) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(CO_ATTESTATION_DOMAIN_V2, bytes(schemeTag), actionDigest, proofDigest)
        );
    }

    /// @notice Retorna o `report_data` completo de 64 bytes (`digest[0..32] || 0x00 * 32`),
    ///         idêntico byte-a-byte a `arkhe_tee::co_attestation::derive_co_attestation_report_data`.
    function computeReportData(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest
    ) public pure returns (bytes memory) {
        bytes32 digest = computeReportDataDigest(proofSchemeId, actionDigest, proofDigest);
        return abi.encodePacked(digest, bytes32(0));
    }

    /// @notice Calcula o digest assinado pelo atestador WAVS/SGX.
    function computeAttestationDigest(
        bytes32 measurement,
        bytes32 reportDataDigest,
        uint64 issuedAt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                TEE_CO_ATTESTATION_DOMAIN,
                block.chainid,
                address(this),
                measurement,
                reportDataDigest,
                issuedAt
            )
        );
    }

    /// @inheritdoc ITeeAttestationVerifier
    /// @dev `teeAttestation` é codificado como:
    ///      `abi.encode(bytes32 measurement, bytes32 reportDataDigest, uint64 issuedAt, bytes signature)`
    function verifyTeeAttestation(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes calldata teeAttestation
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (teeAttestation.length == 0) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        if (teeAttestation.length < 160) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        (
            bytes32 measurement,
            bytes32 reportDataDigest,
            uint64 issuedAt,
            bytes memory signature
        ) = abi.decode(teeAttestation, (bytes32, bytes32, uint64, bytes));

        if (!pinnedMeasurements[measurement]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 expectedReportData =
            computeReportDataDigest(proofSchemeId, actionDigest, proofDigest);
        if (reportDataDigest != expectedReportData) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        if (issuedAt == 0 || issuedAt > block.timestamp) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (block.timestamp - issuedAt > maxAttestationAgeSecs) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        if (signature.length != 65) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(signature, 0x20))
            s := mload(add(signature, 0x40))
            v := byte(0, mload(add(signature, 0x60)))
        }

        if (uint256(s) == 0 || uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 digest = computeAttestationDigest(measurement, reportDataDigest, issuedAt);
        address recovered = ecrecover(digest, v, r, s);
        if (recovered == address(0) || !authorizedAttestors[recovered]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
