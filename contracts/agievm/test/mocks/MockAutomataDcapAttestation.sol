// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IAutomataDcapAttestation} from "../../src/IAutomataDcapAttestation.sol";

/// @title MockAutomataDcapAttestation
/// @notice Simulador exclusivo de testes Foundry para `IAutomataDcapAttestation`
///         (proibido em produção e scripts de deploy).
/// @dev Decodifica o cabeçalho (48 bytes) e o corpo de relatório (SGX 384 bytes ou TDX 584 bytes)
///      de uma citação Intel DCAP v3/v4 bruta — aceitando assinaturas P-256 `high-s` — e devolve o
///      payload canônico `Output` da Automata:
///      `uint16 quoteVersion (BE) || bytes4 tee || uint8 tcbStatus || bytes6 fmspc || bytes quoteBody`.
contract MockAutomataDcapAttestation is IAutomataDcapAttestation {
    bool public constant IS_TEST_MOCK = true;
    uint256 internal constant HEADER_LEN = 48;
    uint256 internal constant SGX_BODY_LEN = 384;
    uint256 internal constant TDX_BODY_LEN = 584;

    bytes4 internal constant SGX_TEE = 0x00000000;
    bytes4 internal constant TDX_TEE = 0x81000000;

    bool public shouldRevert;
    bool public forceFail;
    bytes public failureReason;
    bool public rejectExpiredCert;
    bool public rejectRevokedCrl;
    bool public rejectInvalidQeIdentity;
    uint8 public configuredTcbStatus;
    bytes6 public configuredFmspc;
    bool public useCustomOutput;
    bytes public customOutput;

    constructor() {
        configuredTcbStatus = 0; // Automata TCBStatus.OK -> UpToDate
        configuredFmspc = 0x00906ed50000;
    }

    function setShouldRevert(bool revert_) external {
        shouldRevert = revert_;
    }

    function setForceFail(bool fail_, bytes calldata reason_) external {
        forceFail = fail_;
        failureReason = reason_;
    }

    function setRejectExpiredCert(bool reject_) external {
        rejectExpiredCert = reject_;
    }

    function setRejectRevokedCrl(bool reject_) external {
        rejectRevokedCrl = reject_;
    }

    function setRejectInvalidQeIdentity(bool reject_) external {
        rejectInvalidQeIdentity = reject_;
    }

    function setTcbStatus(uint8 tcbStatus_) external {
        configuredTcbStatus = tcbStatus_;
    }

    function setFmspc(bytes6 fmspc_) external {
        configuredFmspc = fmspc_;
    }

    function setCustomOutput(bool enabled_, bytes calldata output_) external {
        useCustomOutput = enabled_;
        customOutput = output_;
    }

    /// @inheritdoc IAutomataDcapAttestation
    function verifyAndAttestOnChain(bytes calldata rawQuote)
        external
        view
        override
        returns (bool success, bytes memory output)
    {
        if (shouldRevert) {
            revert("AUTOMATA_DCAP_REVERT");
        }
        if (forceFail) {
            return (false, failureReason);
        }
        if (rejectExpiredCert) {
            return (false, bytes("X509_CERT_EXPIRED"));
        }
        if (rejectRevokedCrl) {
            return (false, bytes("PCK_CERT_REVOKED_BY_CRL"));
        }
        if (rejectInvalidQeIdentity) {
            return (false, bytes("QE_IDENTITY_INVALID"));
        }
        if (useCustomOutput) {
            return (true, customOutput);
        }
        if (rawQuote.length < HEADER_LEN) {
            return (false, bytes("QUOTE_TOO_SHORT"));
        }

        // Lê `version` (uint16 LE em offset 0..2) e converte para uint16 BE no Output da Automata.
        uint16 quoteVersion = uint16(uint8(rawQuote[0])) | (uint16(uint8(rawQuote[1])) << 8);
        // Lê `teeType` em ordem de rede (offset 4..8): SGX = 0x00000000, TDX = 0x81000000.
        bytes4 tee = bytes4(rawQuote[4:8]);

        uint256 bodyLen;
        if (quoteVersion == 3 && tee == SGX_TEE) {
            bodyLen = SGX_BODY_LEN;
        } else if (quoteVersion == 4 && tee == SGX_TEE) {
            bodyLen = SGX_BODY_LEN;
        } else if (quoteVersion == 4 && tee == TDX_TEE) {
            bodyLen = TDX_BODY_LEN;
        } else {
            return (false, bytes("UNSUPPORTED_QUOTE_VERSION_OR_TEE"));
        }

        if (rawQuote.length < HEADER_LEN + bodyLen) {
            return (false, bytes("QUOTE_BODY_TRUNCATED"));
        }

        bytes memory quoteBody = rawQuote[HEADER_LEN:HEADER_LEN + bodyLen];
        output = abi.encodePacked(quoteVersion, tee, configuredTcbStatus, configuredFmspc, quoteBody);
        return (true, output);
    }
}
