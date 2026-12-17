// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAutomataDcapAttestation} from "./IAutomataDcapAttestation.sol";
import {IDcapQuoteVerifier} from "./IDcapQuoteVerifier.sol";

/// @title AutomataDcapQuoteVerifierAdapter
/// @notice Adaptador de produção de `IDcapQuoteVerifier` sobre o verificador auditado on-chain Automata DCAP Attestation.
/// @dev Delega a verificação criptográfica da cadeia PCK/QE e colateral PCS ao contrato Automata fixado e
///      extrai `reportData[0..32]`, `mrEnclave` (`mrTd` em TDX), `mrSigner` (`mrSignerSeam` em TDX) e `tcbStatus`
///      em modo estritamente fail-closed.
contract AutomataDcapQuoteVerifierAdapter is IDcapQuoteVerifier {
    error ZeroAddress();

    uint16 public constant QUOTE_VERSION_3 = 3;
    uint16 public constant QUOTE_VERSION_4 = 4;

    bytes4 public constant TEE_TYPE_SGX = 0x00000000;
    bytes4 public constant TEE_TYPE_TDX = 0x00000081;

    uint256 internal constant OUTPUT_HEADER_LEN = 13;
    uint256 internal constant SGX_REPORT_BODY_LEN = 384;
    uint256 internal constant TDX_REPORT_BODY_LEN = 584;

    uint256 internal constant SGX_MIN_OUTPUT_LEN = OUTPUT_HEADER_LEN + SGX_REPORT_BODY_LEN;
    uint256 internal constant TDX_MIN_OUTPUT_LEN = OUTPUT_HEADER_LEN + TDX_REPORT_BODY_LEN;

    uint256 internal constant SGX_MR_ENCLAVE_OFFSET = OUTPUT_HEADER_LEN + 64;
    uint256 internal constant SGX_MR_SIGNER_OFFSET = OUTPUT_HEADER_LEN + 128;
    uint256 internal constant SGX_REPORT_DATA_OFFSET = OUTPUT_HEADER_LEN + 320;

    uint256 internal constant TDX_MR_SIGNER_SEAM_OFFSET = OUTPUT_HEADER_LEN + 64;
    uint256 internal constant TDX_MR_TD_OFFSET = OUTPUT_HEADER_LEN + 136;
    uint256 internal constant TDX_MEASUREMENT_LEN = 48;
    uint256 internal constant TDX_REPORT_DATA_OFFSET = OUTPUT_HEADER_LEN + 520;

    bytes32 internal constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes32 internal constant TCB_SW_HARDENING_NEEDED = keccak256("SwHardeningNeeded");
    bytes32 internal constant TCB_CONFIG_AND_SW_HARDENING_NEEDED = keccak256("ConfigurationAndSwHardeningNeeded");
    bytes32 internal constant TCB_CONFIG_NEEDED = keccak256("ConfigurationNeeded");
    bytes32 internal constant TCB_OUT_OF_DATE = keccak256("OutOfDate");
    bytes32 internal constant TCB_OUT_OF_DATE_CONFIG_NEEDED = keccak256("OutOfDateConfigurationNeeded");
    bytes32 internal constant TCB_REVOKED = keccak256("Revoked");

    /// @notice Contrato on-chain Automata DCAP Attestation fixado de forma imutável no deploy.
    IAutomataDcapAttestation public immutable automataDcapAttestation;

    constructor(address automataDcapAttestation_) {
        if (automataDcapAttestation_ == address(0)) revert ZeroAddress();
        automataDcapAttestation = IAutomataDcapAttestation(automataDcapAttestation_);
    }

    /// @inheritdoc IDcapQuoteVerifier
    function verifyQuote(
        bytes calldata rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) external view override returns (bool valid, bytes32 tcbStatusHash) {
        if (
            rawQuote.length == 0 || expectedReportDataHead == bytes32(0) || expectedMrEnclave == bytes32(0)
                || expectedMrSigner == bytes32(0)
        ) {
            return (false, bytes32(0));
        }

        address target = address(automataDcapAttestation);
        if (target.code.length == 0) {
            return (false, bytes32(0));
        }

        try automataDcapAttestation.verifyAndAttestOnChain(rawQuote) returns (bool success, bytes memory output) {
            if (!success || output.length < OUTPUT_HEADER_LEN) {
                return (false, bytes32(0));
            }
            return _parseAndMatchOutput(output, expectedReportDataHead, expectedMrEnclave, expectedMrSigner);
        } catch {
            return (false, bytes32(0));
        }
    }

    function _parseAndMatchOutput(
        bytes memory output,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) internal pure returns (bool, bytes32) {
        uint16 quoteVersion = (uint16(uint8(output[0])) << 8) | uint16(uint8(output[1]));
        bytes4 teeType = bytes4(
            (uint32(uint8(output[2])) << 24) | (uint32(uint8(output[3])) << 16) | (uint32(uint8(output[4])) << 8)
                | uint32(uint8(output[5]))
        );
        bytes32 tcbHash = _mapTcbStatus(uint8(output[6]));
        if (tcbHash == bytes32(0)) {
            return (false, bytes32(0));
        }

        bytes32 reportDataHead;
        bytes32 mrEnclave;
        bytes32 mrSigner;

        if (teeType == TEE_TYPE_SGX && (quoteVersion == QUOTE_VERSION_3 || quoteVersion == QUOTE_VERSION_4)) {
            if (output.length < SGX_MIN_OUTPUT_LEN) {
                return (false, bytes32(0));
            }
            mrEnclave = _readBytes32(output, SGX_MR_ENCLAVE_OFFSET);
            mrSigner = _readBytes32(output, SGX_MR_SIGNER_OFFSET);
            reportDataHead = _readBytes32(output, SGX_REPORT_DATA_OFFSET);
        } else if (teeType == TEE_TYPE_TDX && quoteVersion == QUOTE_VERSION_4) {
            if (output.length < TDX_MIN_OUTPUT_LEN) {
                return (false, bytes32(0));
            }
            mrSigner = _keccakSlice(output, TDX_MR_SIGNER_SEAM_OFFSET, TDX_MEASUREMENT_LEN);
            mrEnclave = _keccakSlice(output, TDX_MR_TD_OFFSET, TDX_MEASUREMENT_LEN);
            reportDataHead = _readBytes32(output, TDX_REPORT_DATA_OFFSET);
        } else {
            return (false, bytes32(0));
        }

        if (reportDataHead != expectedReportDataHead || mrEnclave != expectedMrEnclave || mrSigner != expectedMrSigner)
        {
            return (false, bytes32(0));
        }

        return (true, tcbHash);
    }

    function _mapTcbStatus(uint8 status) internal pure returns (bytes32) {
        if (status == 0) return TCB_UP_TO_DATE;
        if (status == 1) return TCB_SW_HARDENING_NEEDED;
        if (status == 2) return TCB_CONFIG_AND_SW_HARDENING_NEEDED;
        if (status == 3) return TCB_CONFIG_NEEDED;
        if (status == 4) return TCB_OUT_OF_DATE;
        if (status == 5) return TCB_OUT_OF_DATE_CONFIG_NEEDED;
        if (status == 6) return TCB_REVOKED;
        return bytes32(0);
    }

    function _readBytes32(bytes memory data, uint256 offset) internal pure returns (bytes32 word) {
        assembly ("memory-safe") {
            word := mload(add(add(data, 0x20), offset))
        }
    }

    function _keccakSlice(bytes memory data, uint256 offset, uint256 len) internal pure returns (bytes32 digest) {
        assembly ("memory-safe") {
            digest := keccak256(add(add(data, 0x20), offset), len)
        }
    }
}
