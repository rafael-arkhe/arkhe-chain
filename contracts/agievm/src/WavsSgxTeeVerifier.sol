// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IDcapQuoteVerifier} from "./IDcapQuoteVerifier.sol";
import {IDualFactorTeeVerifier} from "./IDualFactorVerifiers.sol";
import {ITeeAttestationVerifier} from "./IProofSchemeVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title WavsSgxTeeVerifier
/// @notice Verificador on-chain canônico e unificado de co-atestação TEE WAVS/SGX/TDX sob `ITeeAttestationVerifier`.
/// @dev Valida em modo fail-closed:
///      1. Medições de enclave fixadas (`measurement` ou par `(mrEnclave, mrSigner)`);
///      2. Frescor de colateral DCAP (`collateralFetchedAt <= block.timestamp` e idade <= `maxCollateralAge`);
///      3. Status TCB permitido (padrão `keccak256("UpToDate")`);
///      4. Quórum configurável de assinantes WAVS/SGX distintos com normalização estrita ECDSA low-`s`;
///      5. Vínculo exato por domínio de `reportData` / `digest` à ação ou liquidação.
contract WavsSgxTeeVerifier is ITeeAttestationVerifier, IDualFactorTeeVerifier {
    error Unauthorized();
    error ZeroAddress();
    error InvalidMeasurement();
    error InvalidThreshold();
    error InvalidCollateralAge();
    error InvalidTcbStatus();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event EnclaveMeasurementPinned(bytes32 indexed measurement, bool allowed);
    event EnclaveMeasurementPairPinned(
        bytes32 indexed measurementKey, bytes32 indexed mrEnclave, bytes32 indexed mrSigner, bool pinned
    );
    event AttestorAuthorized(address indexed attestor, bool authorized);
    event WavsSignerUpdated(address indexed signer, bool active);
    event QuorumThresholdUpdated(uint256 previousThreshold, uint256 newThreshold);
    event MaxAttestationAgeUpdated(uint64 previousAge, uint64 newAge);
    event MaxCollateralAgeUpdated(uint64 previousMaxAge, uint64 newMaxAge);
    event AllowedTcbStatusUpdated(bytes32 indexed tcbStatusHash, bool allowed);
    event EnforceKeccakReportDataUpdated(bool enforce);
    event DcapQuoteVerifierUpdated(address indexed verifier, bool required);

    /// @notice Prefixo de separação de domínio idêntico ao `REPORT_DATA_DOMAIN` de `arkhe-tee`.
    bytes public constant REPORT_DATA_DOMAIN = "ARKHE-TEE";

    /// @notice Prefixo normativo de separação de domínio compartilhado com `arkhe-tee` e CosmWasm.
    bytes public constant CO_ATTESTATION_DOMAIN_V2 = "ARKHE-TEE-COATTEST-V2";

    /// @notice Resumo SHA-256 pré-computado de `"ARKHE-TEE-COATTEST-V2"` usado na assinatura do atestador WAVS/SGX.
    bytes32 public constant TEE_CO_ATTESTATION_DOMAIN =
        0x893e2a0bb8e278943489fd146e4cbb9c64a3be789373d58c2f8cadd41317342f;

    bytes32 internal constant SCHEME_ID_BN254_GROTH16 = keccak256("PROOF_SCHEME_BN254_GROTH16");
    bytes32 internal constant SCHEME_ID_BLS12_381_GROTH16 = keccak256("PROOF_SCHEME_BLS12_381_GROTH16");
    bytes32 internal constant SCHEME_ID_PQ_STARK_HASH = keccak256("PROOF_SCHEME_PQ_STARK_HASH");
    bytes32 internal constant SCHEME_ID_BN254_GROTH16_TEE_V1 = keccak256("PROOF_SCHEME_BN254_GROTH16_TEE_V1");

    uint256 internal constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Payload codificado via `abi.encode(TeeCoAttestationPayload)` para verificação DCAP em `verifyTeeAttestation`.
    struct TeeCoAttestationPayload {
        bytes32 mrEnclave;
        bytes32 mrSigner;
        bytes32 reportDataDigest;
        uint64 issuedAt;
        bytes32 tcbStatusHash;
        bytes signaturesPacked;
        bytes rawDcapQuote;
    }

    /// @notice Payload codificado via `abi.encode(TeeAttestationPayload)` para verificação DCAP com quórum.
    struct TeeAttestationPayload {
        bytes32 digest;
        bytes reportData;
        bytes32 mrEnclave;
        bytes32 mrSigner;
        uint64 collateralFetchedAt;
        bytes32 tcbStatusHash;
        bytes[] signatures;
        bytes rawDcapQuote;
    }

    address public governance;
    uint256 public quorumThreshold;
    uint64 public maxAttestationAgeSecs;
    uint64 public maxCollateralAge;
    bool public enforceKeccakReportData;
    address public dcapQuoteVerifier;
    bool public requireDcapQuote;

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
        enforceKeccakReportData = true;
        emit EnforceKeccakReportDataUpdated(true);
        requireDcapQuote = true;
        emit DcapQuoteVerifierUpdated(address(0), true);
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
    function setPinnedMeasurement(bytes32 mrEnclave, bytes32 mrSigner, bool pinned) external onlyGovernance {
        if (mrEnclave == bytes32(0) || mrSigner == bytes32(0)) revert InvalidMeasurement();
        bytes32 key = measurementKey(mrEnclave, mrSigner);
        pinnedMeasurements[key] = pinned;
        emit EnclaveMeasurementPinned(key, pinned);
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
        uint256 previous = quorumThreshold;
        quorumThreshold = newThreshold;
        emit QuorumThresholdUpdated(previous, newThreshold);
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

    /// @notice Calcula a chave canônica de fixação de medição de enclave `(mrEnclave, mrSigner)`.
    function measurementKey(bytes32 mrEnclave, bytes32 mrSigner) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(mrEnclave, mrSigner));
    }

    /// @notice Habilita ou desabilita a vinculação estrita de `reportData` a `keccak256(REPORT_DATA_DOMAIN || digest)`.
    function setEnforceKeccakReportData(bool enforce) external onlyGovernance {
        enforceKeccakReportData = enforce;
        emit EnforceKeccakReportDataUpdated(enforce);
    }

    /// @notice Permite ou revoga um resumo de status TCB aceito na verificação DCAP.
    function setAllowedTcbStatus(bytes32 tcbStatusHash, bool allowed) external onlyGovernance {
        if (tcbStatusHash == bytes32(0)) revert InvalidTcbStatus();
        allowedTcbStatuses[tcbStatusHash] = allowed;
        emit AllowedTcbStatusUpdated(tcbStatusHash, allowed);
    }

    /// @notice Configura o verificador on-chain de citações Intel DCAP e se a verificação da citação é obrigatória.
    function setDcapQuoteVerifier(address verifier, bool required) external onlyGovernance {
        if (required && verifier == address(0)) revert ZeroAddress();
        dcapQuoteVerifier = verifier;
        requireDcapQuote = required;
        emit DcapQuoteVerifierUpdated(verifier, required);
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
    ///         `SHA-256("ARKHE-TEE-COATTEST-V2" || scheme_tag || action_digest || proof_digest || workload_id)`.
    function computeReportDataDigest(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes32 workloadId
    ) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(
                CO_ATTESTATION_DOMAIN_V2, _canonicalSchemeTag(proofSchemeId), actionDigest, proofDigest, workloadId
            )
        );
    }

    /// @notice Calcula os primeiros 32 bytes do `report_data` V2 diretamente a partir de uma tag textual.
    function computeReportDataDigestByTag(
        string calldata schemeTag,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes32 workloadId
    ) public pure returns (bytes32) {
        return sha256(
            abi.encodePacked(CO_ATTESTATION_DOMAIN_V2, bytes(schemeTag), actionDigest, proofDigest, workloadId)
        );
    }

    /// @notice Retorna o `report_data` completo de 64 bytes (`digest[0..32] || 0x00 * 32`),
    ///         vinculando explicitamente `proofSchemeId`, `actionDigest`, `proofDigest` e `workloadId`.
    function computeReportData(bytes32 proofSchemeId, bytes32 actionDigest, bytes32 proofDigest, bytes32 workloadId)
        public
        pure
        returns (bytes memory)
    {
        bytes32 digest = computeReportDataDigest(proofSchemeId, actionDigest, proofDigest, workloadId);
        return abi.encodePacked(digest, bytes32(0));
    }

    /// @notice Calcula o digest assinado pelo atestador WAVS/SGX (formato legado compacto v1).
    function computeAttestationDigest(bytes32 measurement, bytes32 reportDataDigest, uint64 issuedAt)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(TEE_CO_ATTESTATION_DOMAIN, block.chainid, address(this), measurement, reportDataDigest, issuedAt)
        );
    }

    /// @notice Calcula o digest assinado pelo quórum WAVS/SGX para `TeeCoAttestationPayload` com citação Intel DCAP.
    function computeCoAttestationDigest(
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 reportDataDigest,
        uint64 issuedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                TEE_CO_ATTESTATION_DOMAIN,
                block.chainid,
                address(this),
                measurementKey(mrEnclave, mrSigner),
                reportDataDigest,
                issuedAt,
                tcbStatusHash
            )
        );
    }

    /// @notice Alias V2 de `computeCoAttestationDigest` para envelopes co-atestados DCAP.
    function computeCoAttestationDigestV2(
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 reportDataDigest,
        uint64 issuedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return computeCoAttestationDigest(mrEnclave, mrSigner, reportDataDigest, issuedAt, tcbStatusHash);
    }

    /// @notice Calcula o digest canônico DCAP assinado pelo quórum WAVS/SGX em `verifyAttestation`.
    function computeSigningDigest(
        bytes32 digest,
        bytes memory reportData,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 collateralFetchedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                REPORT_DATA_DOMAIN,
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

    /// @notice Alias de compatibilidade para `computeSigningDigest`.
    function computeQuorumAttestationDigest(
        bytes32 digest,
        bytes memory reportData,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 collateralFetchedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return computeSigningDigest(digest, reportData, mrEnclave, mrSigner, collateralFetchedAt, tcbStatusHash);
    }

    /// @notice Alias canônico de `computeSigningDigest` para compatibilidade com chamadores DCAP.
    function computeAttestationDigest(
        bytes32 digest,
        bytes memory reportData,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        uint64 collateralFetchedAt,
        bytes32 tcbStatusHash
    ) public view returns (bytes32) {
        return computeSigningDigest(digest, reportData, mrEnclave, mrSigner, collateralFetchedAt, tcbStatusHash);
    }

    /// @inheritdoc ITeeAttestationVerifier
    /// @dev Aceita `abi.encode(TeeCoAttestationPayload)` ou o envelope V2 plano de 7 campos
    ///      `abi.encode(bytes32 mrEnclave, bytes32 mrSigner, bytes32 reportDataDigest, uint64 issuedAt, bytes32 tcbStatusHash, bytes signaturesPacked, bytes rawDcapQuote)`
    ///      (obrigatório quando `requireDcapQuote == true`), o formato estruturado `TeeAttestationPayload`
    ///      (iniciando com offset `0x20`), ou o formato legado de 4 campos
    ///      `abi.encode(bytes32 measurement, bytes32 reportDataDigest, uint64 issuedAt, bytes signaturesPacked)`
    ///      (apenas quando `requireDcapQuote == false`).
    function verifyTeeAttestation(
        bytes32 proofSchemeId,
        bytes32 actionDigest,
        bytes32 proofDigest,
        bytes32 workloadId,
        bytes calldata teeAttestation
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (teeAttestation.length == 0) {
            return (false, ReasonCodes.REJECTED_MISSING_TEE_ATTESTATION);
        }
        if (workloadId == bytes32(0)) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }

        bytes32 expectedReportData = computeReportDataDigest(proofSchemeId, actionDigest, proofDigest, workloadId);

        if (_isCoAttestationPayload(teeAttestation)) {
            TeeCoAttestationPayload memory payload = abi.decode(teeAttestation, (TeeCoAttestationPayload));
            return _verifyCoAttestationV2Fields(
                payload.mrEnclave,
                payload.mrSigner,
                payload.reportDataDigest,
                expectedReportData,
                payload.issuedAt,
                payload.tcbStatusHash,
                payload.signaturesPacked,
                payload.rawDcapQuote
            );
        }

        if (_isValidCoAttestationV2Encoding(teeAttestation)) {
            (
                bytes32 mrEnclave,
                bytes32 mrSigner,
                bytes32 reportDataDigest,
                uint64 issuedAt,
                bytes32 tcbStatusHash,
                bytes memory signaturesPacked,
                bytes memory rawDcapQuote
            ) = abi.decode(teeAttestation, (bytes32, bytes32, bytes32, uint64, bytes32, bytes, bytes));

            return _verifyCoAttestationV2Fields(
                mrEnclave,
                mrSigner,
                reportDataDigest,
                expectedReportData,
                issuedAt,
                tcbStatusHash,
                signaturesPacked,
                rawDcapQuote
            );
        }

        uint256 firstWord;
        assembly {
            firstWord := calldataload(teeAttestation.offset)
        }
        if (firstWord == 0x20) {
            return _verifyQuorumPayloadWithReason(expectedReportData, teeAttestation);
        }

        // Formato legado de 4 campos não carrega citação DCAP: falha fechado sempre que `requireDcapQuote == true`.
        if (requireDcapQuote || !_isValidLegacyEncoding(teeAttestation)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        (bytes32 measurement, bytes32 legacyReportDataDigest, uint64 legacyIssuedAt, bytes memory legacySigsPacked) =
            abi.decode(teeAttestation, (bytes32, bytes32, uint64, bytes));

        if (!pinnedMeasurements[measurement]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (legacyReportDataDigest != expectedReportData) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }
        if (legacyIssuedAt == 0 || legacyIssuedAt > block.timestamp) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (block.timestamp - legacyIssuedAt > maxAttestationAgeSecs) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 digest = computeAttestationDigest(measurement, legacyReportDataDigest, legacyIssuedAt);
        if (!_verifyPackedQuorum(digest, legacySigsPacked)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _verifyCoAttestationV2Fields(
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 reportDataDigest,
        bytes32 expectedReportData,
        uint64 issuedAt,
        bytes32 tcbStatusHash,
        bytes memory signaturesPacked,
        bytes memory rawDcapQuote
    ) internal view returns (bool valid, bytes32 reasonCode) {
        if (!pinnedMeasurements[measurementKey(mrEnclave, mrSigner)]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (!allowedTcbStatuses[tcbStatusHash]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (reportDataDigest != expectedReportData) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }
        if (issuedAt == 0 || issuedAt > block.timestamp) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (block.timestamp - issuedAt > maxAttestationAgeSecs) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (!_verifyDcapQuote(rawDcapQuote, reportDataDigest, mrEnclave, mrSigner, tcbStatusHash)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 coDigest = computeCoAttestationDigest(mrEnclave, mrSigner, reportDataDigest, issuedAt, tcbStatusHash);
        if (!_verifyPackedQuorum(coDigest, signaturesPacked)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @inheritdoc ITeeAttestationVerifier
    /// @dev Valida payload DCAP completo com quórum WAVS/SGX, frescor de colateral, status TCB e layout de `reportData`.
    function verifyAttestation(bytes32 expectedDigest, bytes calldata attestation)
        external
        view
        override(ITeeAttestationVerifier, IDualFactorTeeVerifier)
        returns (bool)
    {
        if (expectedDigest == bytes32(0) || attestation.length == 0 || quorumThreshold == 0) {
            return false;
        }
        return _verifyQuorumPayload(expectedDigest, attestation);
    }

    function _verifyQuorumPayload(bytes32 expectedDigest, bytes calldata attestation) internal view returns (bool) {
        (bool ok,) = _verifyQuorumPayloadWithReason(expectedDigest, attestation);
        return ok;
    }

    function _verifyQuorumPayloadWithReason(bytes32 expectedDigest, bytes calldata attestation)
        internal
        view
        returns (bool, bytes32)
    {
        TeeAttestationPayload memory payload = abi.decode(attestation, (TeeAttestationPayload));

        if (payload.digest != expectedDigest) {
            return (false, ReasonCodes.REJECTED_WORKLOAD_ID_MISMATCH);
        }
        if (!_isValidReportData(expectedDigest, payload.reportData)) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (!pinnedMeasurements[measurementKey(payload.mrEnclave, payload.mrSigner)]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (
            payload.collateralFetchedAt == 0 || payload.collateralFetchedAt > block.timestamp
                || (block.timestamp - payload.collateralFetchedAt) > maxCollateralAge
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        if (!allowedTcbStatuses[payload.tcbStatusHash]) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }
        {
            bytes32 reportDataHead;
            bytes memory rd = payload.reportData;
            assembly ("memory-safe") {
                reportDataHead := mload(add(rd, 0x20))
            }
            if (!_verifyDcapQuote(
                    payload.rawDcapQuote, reportDataHead, payload.mrEnclave, payload.mrSigner, payload.tcbStatusHash
                )) {
                return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            }
        }
        uint256 sigCount = payload.signatures.length;
        if (sigCount < quorumThreshold) {
            return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
        }

        bytes32 signingDigest = computeSigningDigest(
            payload.digest,
            payload.reportData,
            payload.mrEnclave,
            payload.mrSigner,
            payload.collateralFetchedAt,
            payload.tcbStatusHash
        );

        address[] memory seen = new address[](sigCount);
        uint256 validSigners = 0;

        for (uint256 i = 0; i < sigCount; i++) {
            bytes memory sig = payload.signatures[i];
            if (sig.length != 65) {
                return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            }
            address recovered = _recoverPackedSignature(signingDigest, sig, 0);
            if (recovered == address(0) || (!authorizedAttestors[recovered] && !wavsSigners[recovered])) {
                return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
            }
            for (uint256 j = 0; j < validSigners; j++) {
                if (seen[j] == recovered) {
                    return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
                }
            }
            seen[validSigners] = recovered;
            validSigners++;
        }

        if (validSigners >= quorumThreshold) {
            return (true, ReasonCodes.APPROVED);
        }
        return (false, ReasonCodes.REJECTED_INVALID_TEE_ATTESTATION);
    }

    /// @dev Helper interno compartilhado entre `verifyTeeAttestation()` e `verifyAttestation()` para impor
    ///      verificação de citação Intel DCAP e `allowedTcbStatuses` em modo fail-closed.
    function _verifyDcapQuote(
        bytes memory rawDcapQuote,
        bytes32 reportDataHead,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 expectedTcbStatusHash
    ) internal view returns (bool) {
        if (!requireDcapQuote) {
            return true;
        }
        if (
            dcapQuoteVerifier == address(0) || dcapQuoteVerifier.code.length == 0 || rawDcapQuote.length == 0
                || reportDataHead == bytes32(0) || mrEnclave == bytes32(0) || mrSigner == bytes32(0)
        ) {
            return false;
        }
        try IDcapQuoteVerifier(dcapQuoteVerifier)
            .verifyQuote(rawDcapQuote, reportDataHead, mrEnclave, mrSigner) returns (
            bool quoteValid, bytes32 quoteTcbStatusHash
        ) {
            return quoteValid && quoteTcbStatusHash == expectedTcbStatusHash && allowedTcbStatuses[quoteTcbStatusHash];
        } catch {
            return false;
        }
    }

    function _isCoAttestationPayload(bytes calldata data) internal pure returns (bool) {
        if (data.length < 320) {
            return false;
        }
        uint256 headOffset;
        uint256 issuedAtWord;
        uint256 sigsOffset;
        uint256 quoteOffset;
        assembly ("memory-safe") {
            headOffset := calldataload(data.offset)
            issuedAtWord := calldataload(add(data.offset, 0x80))
            sigsOffset := calldataload(add(data.offset, 0xc0))
            quoteOffset := calldataload(add(data.offset, 0xe0))
        }
        if (headOffset != 0x20 || issuedAtWord > type(uint64).max || sigsOffset != 0xe0) {
            return false;
        }
        if (quoteOffset < 0x100 || quoteOffset + 32 > data.length - 32) {
            return false;
        }
        uint256 sigLen;
        uint256 quoteLen;
        assembly ("memory-safe") {
            sigLen := calldataload(add(data.offset, add(0x20, sigsOffset)))
            quoteLen := calldataload(add(data.offset, add(0x20, quoteOffset)))
        }
        if (sigLen > data.length - 0x20 - sigsOffset - 32) {
            return false;
        }
        if (quoteLen > data.length - 0x20 - quoteOffset - 32) {
            return false;
        }
        return true;
    }

    function _isValidCoAttestationV2Encoding(bytes calldata data) internal pure returns (bool) {
        // Cabeçalho ABI de 7 palavras (224 bytes) + 2 comprimentos dinâmicos (64 bytes) = mínimo 288 bytes.
        if (data.length < 288) {
            return false;
        }
        uint256 issuedAtWord;
        uint256 sigOffset;
        uint256 quoteOffset;
        assembly ("memory-safe") {
            issuedAtWord := calldataload(add(data.offset, 0x60))
            sigOffset := calldataload(add(data.offset, 0xa0))
            quoteOffset := calldataload(add(data.offset, 0xc0))
        }
        if (issuedAtWord > type(uint64).max) {
            return false;
        }
        if (sigOffset < 224 || sigOffset > data.length - 32) {
            return false;
        }
        if (quoteOffset < 224 || quoteOffset > data.length - 32) {
            return false;
        }
        uint256 sigLen;
        uint256 quoteLen;
        assembly ("memory-safe") {
            sigLen := calldataload(add(data.offset, sigOffset))
            quoteLen := calldataload(add(data.offset, quoteOffset))
        }
        if (sigLen > data.length - sigOffset - 32) {
            return false;
        }
        if (quoteLen > data.length - quoteOffset - 32) {
            return false;
        }
        return true;
    }

    function _isValidLegacyEncoding(bytes calldata data) internal pure returns (bool) {
        // Cabeçalho ABI de 4 palavras (128 bytes) + comprimento dinâmico (32 bytes) = mínimo 160 bytes.
        if (data.length < 160) {
            return false;
        }
        uint256 issuedAtWord;
        uint256 sigOffset;
        assembly ("memory-safe") {
            issuedAtWord := calldataload(add(data.offset, 0x40))
            sigOffset := calldataload(add(data.offset, 0x60))
        }
        if (issuedAtWord > type(uint64).max || sigOffset < 128 || sigOffset > data.length - 32) {
            return false;
        }
        uint256 sigLen;
        assembly ("memory-safe") {
            sigLen := calldataload(add(data.offset, sigOffset))
        }
        return sigLen <= data.length - sigOffset - 32;
    }

    function _verifyPackedQuorum(bytes32 digest, bytes memory signaturesPacked) internal view returns (bool) {
        if (signaturesPacked.length == 0 || signaturesPacked.length % 65 != 0) {
            return false;
        }
        uint256 sigCount = signaturesPacked.length / 65;
        if (sigCount < quorumThreshold) {
            return false;
        }
        address[] memory seen = new address[](sigCount);
        uint256 validSigners = 0;

        for (uint256 i = 0; i < sigCount; i++) {
            address recovered = _recoverPackedSignature(digest, signaturesPacked, i * 65);
            if (recovered == address(0) || (!authorizedAttestors[recovered] && !wavsSigners[recovered])) {
                return false;
            }
            for (uint256 j = 0; j < validSigners; j++) {
                if (seen[j] == recovered) {
                    return false;
                }
            }
            seen[validSigners] = recovered;
            validSigners++;
        }

        return validSigners >= quorumThreshold;
    }

    function _isValidReportData(bytes32 digest, bytes memory reportData) internal view returns (bool) {
        if (reportData.length != 64) {
            return false;
        }
        bytes32 firstHalf;
        bytes32 secondHalf;
        assembly {
            firstHalf := mload(add(reportData, 0x20))
            secondHalf := mload(add(reportData, 0x40))
        }
        if (firstHalf == bytes32(0) || secondHalf != bytes32(0)) {
            return false;
        }
        if (enforceKeccakReportData) {
            return firstHalf == keccak256(abi.encodePacked(REPORT_DATA_DOMAIN, digest));
        }
        return true;
    }

    function _recoverPackedSignature(bytes32 digest, bytes memory sigBytes, uint256 offset)
        internal
        pure
        returns (address)
    {
        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            let base := add(add(sigBytes, 0x20), offset)
            r := mload(base)
            s := mload(add(base, 0x20))
            v := byte(0, mload(add(base, 0x40)))
        }
        if (v < 27) {
            v += 27;
        }
        if (uint256(s) == 0 || uint256(s) > SECP256K1_HALF_N || (v != 27 && v != 28)) {
            return address(0);
        }
        return ecrecover(digest, v, r, s);
    }
}
