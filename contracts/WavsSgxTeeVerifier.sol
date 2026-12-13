// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title ITeeAttestationVerifier
/// @notice Interface canônica on-chain para verificação fail-closed de atestação TEE WAVS/SGX.
interface ITeeAttestationVerifier {
    /// @notice Verifica se `attestation` é uma atestação TEE WAVS/SGX válida, fresca e vinculada
    ///         ao `expectedDigest` exato (digest da ação ou da liquidação de bloco).
    function verifyAttestation(bytes32 expectedDigest, bytes calldata attestation)
        external
        view
        returns (bool);
}

/// @title WavsSgxTeeVerifier
/// @notice Verificador on-chain de atestação TEE WAVS/SGX para defesa em profundidade com BN254.
/// @dev Valida:
///      1. Vínculo exato de `digest` ao `expectedDigest` da ação ou liquidação;
///      2. Layout de `reportData` de 64 bytes compatível com `arkhe-tee` (`report_data.rs`:
///         primeiros 32 bytes não-nulos e 32 bytes finais zerados);
///      3. Medições de enclave fixadas (`mrEnclave` + `mrSigner`);
///      4. Frescor de colateral DCAP (`collateralFetchedAt <= block.timestamp` e idade <= `maxCollateralAge`);
///      5. Status TCB permitido (ex.: `keccak256("UpToDate")`);
///      6. Quórum de assinantes WAVS/SGX registrados com assinaturas ECDSA low-s distintas.
contract WavsSgxTeeVerifier is ITeeAttestationVerifier {
    /// @notice Prefixo de separação de domínio idêntico ao `REPORT_DATA_DOMAIN` de `arkhe-tee`.
    bytes public constant REPORT_DATA_DOMAIN = "ARKHE-TEE";

    /// @notice Metade da ordem secp256k1 para imposição estrita de normalização low-s.
    uint256 internal constant SECP256K1_HALF_N =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Payload codificado via `abi.encode(TeeAttestationPayload)` recebido em `attestation`.
    struct TeeAttestationPayload {
        bytes32 digest;
        bytes reportData;
        bytes32 mrEnclave;
        bytes32 mrSigner;
        uint64 collateralFetchedAt;
        bytes32 tcbStatusHash;
        bytes[] signatures;
    }

    error Unauthorized();
    error ZeroAddress();
    error InvalidThreshold();
    error InvalidCollateralAge();

    event EnclaveMeasurementPinned(
        bytes32 indexed measurementKey, bytes32 indexed mrEnclave, bytes32 indexed mrSigner, bool pinned
    );
    event WavsSignerUpdated(address indexed signer, bool active);
    event QuorumThresholdUpdated(uint256 previousThreshold, uint256 newThreshold);
    event MaxCollateralAgeUpdated(uint64 previousMaxAge, uint64 newMaxAge);
    event AllowedTcbStatusUpdated(bytes32 indexed tcbStatusHash, bool allowed);

    address public immutable governance;
    uint256 public quorumThreshold;
    uint64 public maxCollateralAge;
    bool public enforceKeccakReportData;

    mapping(bytes32 => bool) public pinnedMeasurements;
    mapping(address => bool) public wavsSigners;
    mapping(bytes32 => bool) public allowedTcbStatuses;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    constructor(address governance_, uint256 quorumThreshold_, uint64 maxCollateralAge_) {
        if (governance_ == address(0)) revert ZeroAddress();
        if (quorumThreshold_ == 0) revert InvalidThreshold();
        if (maxCollateralAge_ == 0) revert InvalidCollateralAge();

        governance = governance_;
        quorumThreshold = quorumThreshold_;
        maxCollateralAge = maxCollateralAge_;
        allowedTcbStatuses[keccak256("UpToDate")] = true;
        emit AllowedTcbStatusUpdated(keccak256("UpToDate"), true);
    }

    /// @notice Fixa ou remove uma medição de enclave `(mrEnclave, mrSigner)` permitida.
    function setPinnedMeasurement(bytes32 mrEnclave, bytes32 mrSigner, bool pinned)
        external
        onlyGovernance
    {
        bytes32 key = measurementKey(mrEnclave, mrSigner);
        pinnedMeasurements[key] = pinned;
        emit EnclaveMeasurementPinned(key, mrEnclave, mrSigner, pinned);
    }

    /// @notice Registra ou revoga um assinante operador do quórum WAVS/SGX.
    function setWavsSigner(address signer, bool active) external onlyGovernance {
        if (signer == address(0)) revert ZeroAddress();
        wavsSigners[signer] = active;
        emit WavsSignerUpdated(signer, active);
    }

    /// @notice Atualiza o limiar mínimo de assinaturas distintas do quórum WAVS/SGX.
    function setQuorumThreshold(uint256 newThreshold) external onlyGovernance {
        if (newThreshold == 0) revert InvalidThreshold();
        uint256 prev = quorumThreshold;
        quorumThreshold = newThreshold;
        emit QuorumThresholdUpdated(prev, newThreshold);
    }

    /// @notice Atualiza o TTL máximo (em segundos) do colateral DCAP.
    function setMaxCollateralAge(uint64 newMaxAge) external onlyGovernance {
        if (newMaxAge == 0) revert InvalidCollateralAge();
        uint64 prev = maxCollateralAge;
        maxCollateralAge = newMaxAge;
        emit MaxCollateralAgeUpdated(prev, newMaxAge);
    }

    /// @notice Configura status TCB aceito pela política on-chain.
    function setAllowedTcbStatus(bytes32 tcbStatusHash, bool allowed) external onlyGovernance {
        allowedTcbStatuses[tcbStatusHash] = allowed;
        emit AllowedTcbStatusUpdated(tcbStatusHash, allowed);
    }

    /// @notice Opcionalmente exige que `reportData[0..32] == keccak256("ARKHE-TEE" || expectedDigest)`
    ///         quando não se utiliza a derivação BLAKE3 off-chain atestada pelo quórum WAVS/SGX.
    function setEnforceKeccakReportData(bool enforce) external onlyGovernance {
        enforceKeccakReportData = enforce;
    }

    /// @notice Calcula a chave canônica de fixação de medição de enclave.
    function measurementKey(bytes32 mrEnclave, bytes32 mrSigner) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(mrEnclave, mrSigner));
    }

    /// @notice Calcula o digest canônico separado por domínio assinado pelo quórum WAVS/SGX.
    function computeAttestationDigest(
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

    /// @inheritdoc ITeeAttestationVerifier
    function verifyAttestation(bytes32 expectedDigest, bytes calldata attestation)
        external
        view
        override
        returns (bool)
    {
        if (expectedDigest == bytes32(0) || attestation.length == 0 || quorumThreshold == 0) {
            return false;
        }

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

        bytes32 signingDigest = computeAttestationDigest(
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
