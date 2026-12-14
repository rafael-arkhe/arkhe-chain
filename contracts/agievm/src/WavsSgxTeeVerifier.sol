// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IDualFactorTeeVerifier} from "./IDualFactorVerifiers.sol";
import {ITeeAttestationVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title WavsSgxTeeVerifier
/// @notice Verificador on-chain canônico de co-atestação TEE WAVS/SGX/TDX sob `ITeeAttestationVerifier`.
/// @dev Unifica a verificação de co-atestação por domínio (`verifyTeeAttestation`) e a verificação de
///      duplo fator com quórum WAVS/SGX, frescor de colateral DCAP, medições `(mrEnclave, mrSigner)`
///      e status TCB (`verifyAttestation` / `verifyTeeAttestation`).
contract WavsSgxTeeVerifier is ITeeAttestationVerifier, IDualFactorTeeVerifier {
    error Unauthorized();
    error ZeroAddress();
    error InvalidMeasurement();
    error InvalidThreshold();
    error InvalidCollateralAge();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event EnclaveMeasurementPinned(bytes32 indexed measurement, bool allowed);
    event EnclaveMeasurementPairPinned(
        bytes32 indexed measurementKey,
        bytes32 indexed mrEnclave,
        bytes32 indexed mrSigner,
        bool pinned
    );
    event AttestorAuthorized(address indexed attestor, bool authorized);
    event WavsSignerUpdated(address indexed signer, bool active);
    event QuorumThresholdUpdated(uint256 previousThreshold, uint256 newThreshold);
    event MaxAttestationAgeUpdated(uint64 previousAge, uint64 newAge);
    event MaxCollateralAgeUpdated(uint64 previousMaxAge, uint64 newMaxAge);
    event AllowedTcbStatusUpdated(bytes32 indexed tcbStatusHash, bool allowed);

    /// @notice Prefixo normativo de separação de domínio compartilhado com `arkhe-tee` e CosmWasm.
    bytes public constant CO_ATTESTATION_DOMAIN_V2 = "ARKHE-TEE-COATTEST-V2";

    /// @notice Resumo SHA-256 pré-computado de `"ARKHE-TEE-COATTEST-V2"` usado na assinatura do atestador WAVS/SGX.
    bytes32 public constant TEE_CO_ATTESTATION_DOMAIN =
        0x893e2a0bb8e278943489fd146e4cbb9c64a3be789373d58c2f8cadd41317342f;

    bytes public constant REPORT_DATA_DOMAIN = "ARKHE-TEE";

    bytes32 internal constant SCHEME_ID_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");
    bytes32 internal constant SCHEME_ID_BLS12_381_GROTH16 =
        keccak256("PROOF_SCHEME_BLS12_381_GROTH16");
    bytes32 internal constant SCHEME_ID_PQ_STARK_HASH = keccak256("PROOF_SCHEME_PQ_STARK_HASH");
    bytes32 internal constant SCHEME_ID_BN254_GROTH16_TEE_V1 =
        keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Payload estruturado para verificação com quórum WAVS/SGX, frescor DCAP e status TCB.
    struct TeeAttestationPayload {
        bytes32 digest;
        bytes reportData;
        bytes32 mrEnclave;
        bytes32 mrSigner;
        uint64 collateralFetchedAt;
        bytes32 tcbStatusHash;
        bytes[] signatures;
    }

    address public governance;
    uint256 public quorumThreshold;
    uint64 public maxAttestationAgeSecs;
    uint64 public maxCollateralAge;
    bool public enforceKeccakReportData;

    mapping(bytes32 => bool) public pinnedMeasurements;
    mapping(address => bool) public authorizedAttestors;
    mapping(address => bool) public wavsSigners;
    mapping(bytes32 => bool) public allowedTcbStatuses;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, uint64 maxAttestationAgeSecs_) {
        if (governance_ == address(0)) revert ZeroAddress();
        uint64 effectiveAge = maxAttestationAgeSecs_ == 0 ? 3600 : maxAttestationAgeSecs_;
        governance = governance_;
        quorumThreshold = 1;
        maxAttestationAgeSecs = effectiveAge;
        maxCollateralAge = effectiveAge;
        allowedTcbStatuses[keccak256("UpToDate")] = true;
        emit AllowedTcbStatusUpdated(keccak256("UpToDate"), true);
    }

    /// @notice Transfere a autoridade de governança do verificador TEE.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Fixa ou remove uma medição única de enclave (`mrEnclave` / `MRTD`).
    function setPinnedMeasurement(bytes32 measurement, bool allowed) external onlyGovernance {
        if (measurement == bytes32(0)) revert InvalidMeasurement();
        pinnedMeasurements[measurement] = allowed;
        emit EnclaveMeasurementPinned(measurement, allowed);
    }

    /// @notice Fixa ou remove um par de medições de enclave `(mrEnclave, mrSigner)`.
    function setPinnedMeasurement(bytes32 mrEnclave, bytes32 mrSigner, bool pinned)
        external
        onlyGovernance
    {
        if (mrEnclave == bytes32(0) && mrSigner == bytes32(0)) revert InvalidMeasurement();
        bytes32 key = measurementKey(mrEnclave, mrSigner);
        pinnedMeasurements[key] = pinned;
        emit EnclaveMeasurementPairPinned(key, mrEnclave, mrSigner, pinned);
    }

    /// @notice Autoriza ou revoga um atestador WAVS/SGX (também sincronizado no conjunto de quórum).
    function setAuthorizedAttestor(address attestor, bool authorized) external onlyGovernance {
        if (attestor == address(0)) revert ZeroAddress();
        authorizedAttestors[attestor] = authorized;
        wavsSigners[attestor] = authorized;
        emit AttestorAuthorized(attestor, authorized);
        emit WavsSignerUpdated(attestor, authorized);
    }

    /// @notice Registra ou revoga um assinante operador do quórum WAVS/SGX.
    function setWavsSigner(address signer, bool active) external onlyGovernance {
        if (signer == address(0)) revert ZeroAddress();
        wavsSigners[signer] = active;
        authorizedAttestors[signer] = active;
        emit WavsSignerUpdated(signer, active);
        emit AttestorAuthorized(signer, active);
    }

    /// @notice Atualiza o limiar mínimo de assinaturas distintas do quórum WAVS/SGX.
    function setQuorumThreshold(uint256 newThreshold) external onlyGovernance {
        if (newThreshold == 0) revert InvalidThreshold();
        uint256 prev = quorumThreshold;
        quorumThreshold = newThreshold;
        emit QuorumThresholdUpdated(prev, newThreshold);
    }

    /// @notice Atualiza o TTL máximo (em segundos) para co-atestações emitidas.
    function setMaxAttestationAgeSecs(uint64 newMaxAgeSecs) external onlyGovernance {
        if (newMaxAgeSecs == 0) revert InvalidCollateralAge();
        uint64 previous = maxAttestationAgeSecs;
        maxAttestationAgeSecs = newMaxAgeSecs;
        maxCollateralAge = newMaxAgeSecs;
        emit MaxAttestationAgeUpdated(previous, newMaxAgeSecs);
        emit MaxCollateralAgeUpdated(previous, newMaxAgeSecs);
    }

    /// @notice Atualiza o TTL máximo (em segundos) do colateral DCAP.
    function setMaxCollateralAge(uint64 newMaxAge) external onlyGovernance {
        if (newMaxAge == 0) revert InvalidCollateralAge();
        uint64 prev = maxCollateralAge;
        maxCollateralAge = newMaxAge;
        maxAttestationAgeSecs = newMaxAge;
        emit MaxCollateralAgeUpdated(prev, newMaxAge);
        emit MaxAttestationAgeUpdated(prev, newMaxAge);
    }

    /// @notice Configura status TCB aceito pela política on-chain (padrão: `keccak256("UpToDate")`).
    function setAllowedTcbStatus(bytes32 tcbStatusHash, bool allowed) external onlyGovernance {
        allowedTcbStatuses[tcbStatusHash] = allowed;
        emit AllowedTcbStatusUpdated(tcbStatusHash, allowed);
    }

    /// @notice Opcionalmente exige `reportData[0..32] == keccak256("ARKHE-TEE" || expectedDigest)`.
    function setEnforceKeccakReportData(bool enforce) external onlyGovernance {
        enforceKeccakReportData = enforce;
    }

    /// @notice Calcula a chave canônica de fixação de medição de enclave `(mrEnclave, mrSigner)`.
    function measurementKey(bytes32 mrEnclave, bytes32 mrSigner) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(mrEnclave, mrSigner));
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

    /// @notice Calcula o digest assinado pelo atestador WAVS/SGX (formato compacto v1).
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

    /// @notice Calcula o digest canônico separado por domínio assinado pelo quórum WAVS/SGX (DCAP + TCB).
    function computeQuorumAttestationDigest(
        bytes32 digest,
        bytes memory reportData,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 collateralFetchedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("ARKHE_WAVS_SGX_TEE_ATTESTATION_V1"),
                block.chainid,
                address(this),
                digest,
                keccak256(reportData),
                mrEnclave,
                mrSigner,
                collateralFetchedAt,
                tcbStatusHash
            )
        );
    }

    /// @notice Alias de compatibilidade para `computeQuorumAttestationDigest`.
    function computeAttestationDigest(
        bytes32 digest,
        bytes memory reportData,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 collateralFetchedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return computeQuorumAttestationDigest(
            digest, reportData, mrEnclave, mrSigner, collateralFetchedAt, tcbStatusHash
        );
    }

    /// @inheritdoc ITeeAttestationVerifier
    /// @dev Aceita tanto o formato compacto v1 `(bytes32 measurement, bytes32 reportDataDigest, uint64 issuedAt, bytes signature)`
    ///      quando `quorumThreshold == 1`, quanto o formato estruturado completo `TeeAttestationPayload`
    ///      com quórum WAVS/SGX, frescor de colateral DCAP e status TCB.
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

        bytes32 expectedReportData =
            computeReportDataDigest(proofSchemeId, actionDigest, proofDigest);

        // Detecta formato estruturado `TeeAttestationPayload` (inicia com offset de tuple 0x20)
        // vs formato compacto v1 `(measurement, reportDataDigest, issuedAt, signature)`.
        uint256 firstWord;
        assembly {
            firstWord := calldataload(teeAttestation.offset)
        }
        if (firstWord == 0x20) {
            bool ok = _verifyQuorumPayload(expectedReportData, teeAttestation);
            return ok
                ? (true, ReasonCodes.APPROVED)
                : (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        // Formato compacto v1: exige quórum == 1 (fail-closed quando quórum > 1 foi configurado).
        if (quorumThreshold > 1) {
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
        if (reportDataDigest != expectedReportData) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (issuedAt == 0 || issuedAt > block.timestamp) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (block.timestamp - issuedAt > maxAttestationAgeSecs) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 digest = computeAttestationDigest(measurement, reportDataDigest, issuedAt);
        address recovered = _recoverLowS(digest, signature);
        if (recovered == address(0) || (!authorizedAttestors[recovered] && !wavsSigners[recovered]))
        {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc IDualFactorTeeVerifier
    function verifyAttestation(bytes32 expectedDigest, bytes calldata attestation)
        external
        view
        override
        returns (bool)
    {
        if (expectedDigest == bytes32(0) || attestation.length == 0 || quorumThreshold == 0) {
            return false;
        }
        return _verifyQuorumPayload(expectedDigest, attestation);
    }

    function _verifyQuorumPayload(bytes32 expectedDigest, bytes calldata attestation)
        internal
        view
        returns (bool)
    {
        TeeAttestationPayload memory payload = abi.decode(attestation, (TeeAttestationPayload));

        // 1. Vínculo exato ao digest da ação ou liquidação de bloco.
        if (payload.digest != expectedDigest) {
            return false;
        }

        // 2. Layout de report_data de 64 bytes compatível com `arkhe-tee` (32 bytes digest + 32 bytes zero).
        if (!_isValidReportData(expectedDigest, payload.reportData)) {
            return false;
        }

        // 3. Medição de enclave obrigatoriamente fixada (fail-closed contra enclaves desconhecidos).
        if (!pinnedMeasurements[measurementKey(payload.mrEnclave, payload.mrSigner)]) {
            return false;
        }

        // 4. Frescor estrito do colateral DCAP (rejeita timestamps futuros ou expirados).
        if (
            payload.collateralFetchedAt == 0 || payload.collateralFetchedAt > block.timestamp
                || (block.timestamp - payload.collateralFetchedAt) > maxCollateralAge
        ) {
            return false;
        }

        // 5. Status TCB permitido pela governança.
        if (!allowedTcbStatuses[payload.tcbStatusHash]) {
            return false;
        }

        // 6. Quórum de assinantes WAVS/SGX distintos com normalização low-s.
        uint256 sigCount = payload.signatures.length;
        if (sigCount < quorumThreshold) {
            return false;
        }

        bytes32 signingDigest = computeQuorumAttestationDigest(
            payload.digest,
            payload.reportData,
            payload.mrEnclave,
            payload.mrSigner,
            payload.collateralFetchedAt,
            payload.tcbStatusHash
        );

        address[] memory seen = new address[](sigCount);
        uint256 validCount = 0;

        for (uint256 i = 0; i < sigCount; i++) {
            address recovered = _recoverLowS(signingDigest, payload.signatures[i]);
            if (recovered == address(0) || !wavsSigners[recovered]) {
                return false;
            }
            for (uint256 j = 0; j < validCount; j++) {
                if (seen[j] == recovered) {
                    return false;
                }
            }
            seen[validCount] = recovered;
            validCount++;
        }

        return validCount >= quorumThreshold;
    }

    function _isValidReportData(bytes32 expectedDigest, bytes memory reportData)
        internal
        view
        returns (bool)
    {
        if (reportData.length != 64) {
            return false;
        }

        bytes32 head;
        bytes32 tail;
        assembly {
            head := mload(add(reportData, 0x20))
            tail := mload(add(reportData, 0x40))
        }

        if (head == bytes32(0) || tail != bytes32(0)) {
            return false;
        }

        if (enforceKeccakReportData) {
            bytes32 expectedHead = keccak256(abi.encodePacked(REPORT_DATA_DOMAIN, expectedDigest));
            if (head != expectedHead) {
                return false;
            }
        }

        return true;
    }

    function _recoverLowS(bytes32 digest, bytes memory sig) internal pure returns (address) {
        if (sig.length != 65) {
            return address(0);
        }
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := mload(add(sig, 0x20))
            s := mload(add(sig, 0x40))
            v := byte(0, mload(add(sig, 0x60)))
        }
        if (v < 27) {
            v += 27;
        }
        if (v != 27 && v != 28) {
            return address(0);
        }
        if (uint256(s) == 0 || uint256(s) > SECP256K1_HALF_N) {
            return address(0);
        }
        return ecrecover(digest, v, r, s);
    }
}
