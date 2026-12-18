// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAutomataDcapAttestation} from "./IAutomataDcapAttestation.sol";
import {IDcapQuoteVerifier} from "./IDcapQuoteVerifier.sol";

/// @title AutomataDcapQuoteAdapter
/// @notice Adaptador fino sob `IDcapQuoteVerifier` que delega a verificação Intel SGX v3 / TDX v4 DCAP
///         ao contrato auditado `AutomataDcapAttestationFee` (ou equivalente ZK-DCAP) e impõe checagens
///         pós-verificação fail-closed (`DEBUG == 0`, vínculo de `reportData[0..32]`, medições completas
///         de 32 bytes para SGX e 48 bytes via `keccak256` para TDX, e mapeamento canônico de status TCB).
contract AutomataDcapQuoteAdapter is IDcapQuoteVerifier {
    error Unauthorized();
    error ZeroAddress();
    error InvalidGasCap();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event AutomataAttestationUpdated(
        address indexed previousAttestation, address indexed newAttestation, bool zkDcapMode
    );
    event PccsRouterUpdated(address indexed previousRouter, address indexed newRouter);
    event VerifyGasCapUpdated(uint256 previousGasCap, uint256 newGasCap);

    uint16 public constant QUOTE_VERSION_3 = 3;
    uint16 public constant QUOTE_VERSION_4 = 4;
    bytes4 public constant TEE_TYPE_SGX = 0x00000000;
    bytes4 public constant TEE_TYPE_TDX = 0x81000000;

    uint256 public constant DEFAULT_VERIFY_GAS_CAP = 5_000_000;
    uint256 public constant MIN_VERIFY_GAS_CAP = 100_000;

    // Layout canônico do `Output` retornado por `AutomataDcapAttestationFee.verifyAndAttestOnChain`:
    // [0..2)   uint16 quoteVersion (BE)
    // [2..6)   bytes4 tee (SGX = 0x00000000, TDX = 0x81000000)
    // [6..7)   uint8 tcbStatus (enum TCBStatus da Automata)
    // [7..13)  bytes6 fmspc
    // [13..)   bytes quoteBody (384 bytes para SGX EnclaveReport; >= 584 bytes para TDX ReportBody)
    uint256 internal constant OUTPUT_HEADER_LEN = 13;
    uint256 internal constant SGX_REPORT_BODY_LEN = 384;
    uint256 internal constant TDX_REPORT_BODY_LEN = 584;

    uint256 internal constant SGX_ATTRIBUTES_OFFSET = 48;
    uint256 internal constant SGX_MR_ENCLAVE_OFFSET = 64;
    uint256 internal constant SGX_MR_SIGNER_OFFSET = 128;
    uint256 internal constant SGX_REPORT_DATA_OFFSET = 320;

    uint256 internal constant TDX_MR_SIGNER_SEAM_OFFSET = 64;
    uint256 internal constant TDX_TD_ATTRIBUTES_OFFSET = 120;
    uint256 internal constant TDX_MR_TD_OFFSET = 136;
    uint256 internal constant TDX_REPORT_DATA_OFFSET = 520;
    uint256 internal constant TDX_MEASUREMENT_LEN = 48;

    uint8 internal constant SGX_DEBUG_FLAG_MASK = 0x02;
    uint8 internal constant TDX_DEBUG_FLAG_MASK = 0x01;

    bytes32 public constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes32 public constant TCB_SW_HARDENING_NEEDED = keccak256("SWHardeningNeeded");
    bytes32 public constant TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED = keccak256("ConfigurationAndSWHardeningNeeded");
    bytes32 public constant TCB_CONFIGURATION_NEEDED = keccak256("ConfigurationNeeded");
    bytes32 public constant TCB_OUT_OF_DATE = keccak256("OutOfDate");
    bytes32 public constant TCB_OUT_OF_DATE_CONFIGURATION_NEEDED = keccak256("OutOfDateConfigurationNeeded");
    bytes32 public constant TCB_REVOKED = keccak256("Revoked");

    address public governance;
    address public automataAttestation;
    address public pccsRouter;
    uint256 public verifyGasCap;
    bool public zkDcapMode;

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    /// @param governance_ Endereço de governança autorizado a atualizar o verificador Automata, PCCS Router e teto de gas.
    /// @param automataAttestation_ Endereço do contrato `AutomataDcapAttestationFee` (ou verificador ZK-DCAP compatível).
    /// @param pccsRouter_ Endereço do Automata PCCS Router associado na rede AGIEVM (opcional para auditoria operacional).
    /// @param verifyGasCap_ Teto de gas para a chamada externa `verifyAndAttestOnChain` (`0` usa `DEFAULT_VERIFY_GAS_CAP`).
    /// @param zkDcapMode_ Verdadeiro quando implantado em modo fallback ZK-DCAP para redes sem pré-compilado RIP-7212.
    constructor(
        address governance_,
        address automataAttestation_,
        address pccsRouter_,
        uint256 verifyGasCap_,
        bool zkDcapMode_
    ) {
        if (governance_ == address(0) || automataAttestation_ == address(0)) {
            revert ZeroAddress();
        }
        uint256 effectiveGasCap = verifyGasCap_ == 0 ? DEFAULT_VERIFY_GAS_CAP : verifyGasCap_;
        if (effectiveGasCap < MIN_VERIFY_GAS_CAP) revert InvalidGasCap();

        governance = governance_;
        automataAttestation = automataAttestation_;
        pccsRouter = pccsRouter_;
        verifyGasCap = effectiveGasCap;
        zkDcapMode = zkDcapMode_;

        emit GovernanceUpdated(address(0), governance_);
        emit AutomataAttestationUpdated(address(0), automataAttestation_, zkDcapMode_);
        emit PccsRouterUpdated(address(0), pccsRouter_);
        emit VerifyGasCapUpdated(0, effectiveGasCap);
    }

    /// @notice Transfere a autoridade de governança do adaptador.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Atualiza o endereço do verificador `AutomataDcapAttestationFee` (ou fallback ZK-DCAP).
    function setAutomataAttestation(address newAttestation, bool zkDcapMode_) external onlyGovernance {
        if (newAttestation == address(0)) revert ZeroAddress();
        address previous = automataAttestation;
        automataAttestation = newAttestation;
        zkDcapMode = zkDcapMode_;
        emit AutomataAttestationUpdated(previous, newAttestation, zkDcapMode_);
    }

    /// @notice Atualiza a referência registrada do Automata PCCS Router na rede AGIEVM.
    function setPccsRouter(address newPccsRouter) external onlyGovernance {
        address previous = pccsRouter;
        pccsRouter = newPccsRouter;
        emit PccsRouterUpdated(previous, newPccsRouter);
    }

    /// @notice Atualiza o teto de gas imposto à chamada `verifyAndAttestOnChain`.
    function setVerifyGasCap(uint256 newGasCap) external onlyGovernance {
        if (newGasCap < MIN_VERIFY_GAS_CAP) revert InvalidGasCap();
        uint256 previous = verifyGasCap;
        verifyGasCap = newGasCap;
        emit VerifyGasCapUpdated(previous, newGasCap);
    }

    /// @inheritdoc IDcapQuoteVerifier
    function verifyQuote(
        bytes calldata rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) external view override returns (bool valid, bytes32 tcbStatusHash) {
        address attestation = automataAttestation;
        if (
            attestation == address(0) || attestation.code.length == 0 || rawQuote.length == 0
                || expectedReportDataHead == bytes32(0) || expectedMrEnclave == bytes32(0)
                || expectedMrSigner == bytes32(0)
        ) {
            return (false, bytes32(0));
        }

        try IAutomataDcapAttestation(attestation).verifyAndAttestOnChain{gas: verifyGasCap}(rawQuote) returns (
            bool success, bytes memory output
        ) {
            if (!success) {
                return (false, bytes32(0));
            }
            return _verifyAutomataOutput(output, expectedReportDataHead, expectedMrEnclave, expectedMrSigner);
        } catch {
            return (false, bytes32(0));
        }
    }

    /// @dev Decodifica o payload verificado retornado pela Automata e impõe todas as invariantes fail-closed.
    function _verifyAutomataOutput(
        bytes memory output,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) internal pure returns (bool valid, bytes32 tcbStatusHash) {
        if (output.length < OUTPUT_HEADER_LEN) {
            return (false, bytes32(0));
        }

        uint16 quoteVersion = (uint16(uint8(output[0])) << 8) | uint16(uint8(output[1]));
        bytes4 tee = _readBytes4(output, 2);
        uint8 rawTcbStatus = uint8(output[6]);

        (bool tcbRecognized, bytes32 mappedTcbHash) = _mapTcbStatus(rawTcbStatus);
        if (!tcbRecognized) {
            return (false, bytes32(0));
        }

        if (tee == TEE_TYPE_SGX && (quoteVersion == QUOTE_VERSION_3 || quoteVersion == QUOTE_VERSION_4)) {
            if (output.length < OUTPUT_HEADER_LEN + SGX_REPORT_BODY_LEN) {
                return (false, bytes32(0));
            }
            // Impõe `attributes.DEBUG == 0` (SGX EnclaveReport offset 48, bit 1).
            if ((uint8(output[OUTPUT_HEADER_LEN + SGX_ATTRIBUTES_OFFSET]) & SGX_DEBUG_FLAG_MASK) != 0) {
                return (false, bytes32(0));
            }
            bytes32 mrEnclave = _readBytes32(output, OUTPUT_HEADER_LEN + SGX_MR_ENCLAVE_OFFSET);
            bytes32 mrSigner = _readBytes32(output, OUTPUT_HEADER_LEN + SGX_MR_SIGNER_OFFSET);
            bytes32 reportDataHead = _readBytes32(output, OUTPUT_HEADER_LEN + SGX_REPORT_DATA_OFFSET);
            if (
                mrEnclave != expectedMrEnclave || mrSigner != expectedMrSigner
                    || reportDataHead != expectedReportDataHead
            ) {
                return (false, bytes32(0));
            }
            return (true, mappedTcbHash);
        }

        if (tee == TEE_TYPE_TDX && quoteVersion == QUOTE_VERSION_4) {
            if (output.length < OUTPUT_HEADER_LEN + TDX_REPORT_BODY_LEN) {
                return (false, bytes32(0));
            }
            // Impõe `td_attributes.DEBUG == 0` (TDX TD10ReportBody offset 120, bit 0).
            if ((uint8(output[OUTPUT_HEADER_LEN + TDX_TD_ATTRIBUTES_OFFSET]) & TDX_DEBUG_FLAG_MASK) != 0) {
                return (false, bytes32(0));
            }
            bytes32 mrTdHash = _keccakSlice(output, OUTPUT_HEADER_LEN + TDX_MR_TD_OFFSET, TDX_MEASUREMENT_LEN);
            bytes32 mrSignerSeamHash =
                _keccakSlice(output, OUTPUT_HEADER_LEN + TDX_MR_SIGNER_SEAM_OFFSET, TDX_MEASUREMENT_LEN);
            bytes32 reportDataHead = _readBytes32(output, OUTPUT_HEADER_LEN + TDX_REPORT_DATA_OFFSET);
            if (
                mrTdHash != expectedMrEnclave || mrSignerSeamHash != expectedMrSigner
                    || reportDataHead != expectedReportDataHead
            ) {
                return (false, bytes32(0));
            }
            return (true, mappedTcbHash);
        }

        return (false, bytes32(0));
    }

    function _mapTcbStatus(uint8 rawStatus) internal pure returns (bool recognized, bytes32 statusHash) {
        if (rawStatus == 0) return (true, TCB_UP_TO_DATE);
        if (rawStatus == 1) return (true, TCB_SW_HARDENING_NEEDED);
        if (rawStatus == 2) return (true, TCB_CONFIGURATION_AND_SW_HARDENING_NEEDED);
        if (rawStatus == 3) return (true, TCB_CONFIGURATION_NEEDED);
        if (rawStatus == 4) return (true, TCB_OUT_OF_DATE);
        if (rawStatus == 5) return (true, TCB_OUT_OF_DATE_CONFIGURATION_NEEDED);
        if (rawStatus == 6) return (true, TCB_REVOKED);
        return (false, bytes32(0));
    }

    function _readBytes4(bytes memory data, uint256 offset) internal pure returns (bytes4 out) {
        assembly {
            out := mload(add(add(data, 0x20), offset))
        }
    }

    function _readBytes32(bytes memory data, uint256 offset) internal pure returns (bytes32 out) {
        assembly {
            out := mload(add(add(data, 0x20), offset))
        }
    }

    function _keccakSlice(bytes memory data, uint256 offset, uint256 len) internal pure returns (bytes32 out) {
        assembly {
            out := keccak256(add(add(data, 0x20), offset), len)
        }
    }
}
