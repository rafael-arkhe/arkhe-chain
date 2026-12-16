// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AutomataDcapQuoteVerifierAdapter} from "../src/AutomataDcapQuoteVerifierAdapter.sol";
import {IAutomataDcapAttestation} from "../src/IAutomataDcapAttestation.sol";
import {IDcapQuoteVerifier} from "../src/IDcapQuoteVerifier.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";

/// @notice Stub local de `IAutomataDcapAttestation` para vetores dourados Intel SGX/TDX no contrato de teste.
contract MockAutomataDcapAttestation is IAutomataDcapAttestation {
    bool public nextSuccess;
    bool public shouldRevert;
    bytes public nextOutput;

    constructor(bool success_, bytes memory output_) {
        nextSuccess = success_;
        nextOutput = output_;
    }

    function setResponse(bool success_, bytes memory output_, bool revert_) external {
        nextSuccess = success_;
        nextOutput = output_;
        shouldRevert = revert_;
    }

    function verifyAndAttestOnChain(bytes calldata rawQuote)
        external
        view
        override
        returns (bool success, bytes memory output)
    {
        if (shouldRevert) {
            revert("AUTOMATA_DCAP_REVERT");
        }
        if (rawQuote.length == 0) {
            return (false, bytes("EMPTY_QUOTE"));
        }
        return (nextSuccess, nextOutput);
    }
}

/// @title DcapQuoteVerifierContractTest
/// @notice Suíte parametrizada de contrato `IDcapQuoteVerifier` validando invariantes fail-closed
///         sobre `MockDcapQuoteVerifier` e `AutomataDcapQuoteVerifierAdapter` com vetores dourados SGX/TDX.
contract DcapQuoteVerifierContractTest is Test {
    bytes32 internal constant REPORT_DATA_HEAD = keccak256("arkhe-dcap-report-data-head-v1");
    bytes32 internal constant SGX_MR_ENCLAVE = keccak256("arkhe-sgx-mrenclave-v1");
    bytes32 internal constant SGX_MR_SIGNER = keccak256("arkhe-sgx-mrsigner-v1");
    bytes32 internal constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes32 internal constant TCB_SW_HARDENING = keccak256("SwHardeningNeeded");
    bytes32 internal constant TCB_REVOKED = keccak256("Revoked");
    bytes internal constant SAMPLE_QUOTE = hex"03000200000000000102030405060708";

    function _buildSgxVerifiedOutput(
        uint16 version,
        uint8 tcbStatus,
        bytes32 mrEnclave,
        bytes32 mrSigner,
        bytes32 reportDataHead
    ) internal pure returns (bytes memory output) {
        output = new bytes(13 + 384);
        output[0] = bytes1(uint8(version >> 8));
        output[1] = bytes1(uint8(version));
        // teeType = 0x00000000 (SGX)
        output[6] = bytes1(tcbStatus);
        // fmspc = 0x00906ed50000
        output[7] = 0x00;
        output[8] = 0x90;
        output[9] = 0x6e;
        output[10] = 0xd5;

        _writeBytes32(output, 13 + 64, mrEnclave);
        _writeBytes32(output, 13 + 128, mrSigner);
        _writeBytes32(output, 13 + 320, reportDataHead);
    }

    function _buildTdxVerifiedOutput(
        uint8 tcbStatus,
        bytes memory mrTd48,
        bytes memory mrSignerSeam48,
        bytes32 reportDataHead
    ) internal pure returns (bytes memory output) {
        require(mrTd48.length == 48 && mrSignerSeam48.length == 48, "tdx measurement len");
        output = new bytes(13 + 584);
        output[0] = 0x00;
        output[1] = 0x04; // Quote V4
        // teeType = 0x00000081 (TDX)
        output[5] = 0x81;
        output[6] = bytes1(tcbStatus);
        output[7] = 0x50;
        output[8] = 0x80;
        output[9] = 0x6f;
        output[10] = 0x00;

        for (uint256 i = 0; i < 48; i++) {
            output[13 + 64 + i] = mrSignerSeam48[i];
            output[13 + 136 + i] = mrTd48[i];
        }
        _writeBytes32(output, 13 + 520, reportDataHead);
    }

    function _writeBytes32(bytes memory buf, uint256 offset, bytes32 val) internal pure {
        for (uint256 i = 0; i < 32; i++) {
            buf[offset + i] = val[i];
        }
    }

    function _assertRejectsEmptyQuote(IDcapQuoteVerifier verifier) internal view {
        (bool valid, bytes32 tcbHash) = verifier.verifyQuote("", REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);
        assertFalse(valid, "citacao vazia deve falhar fechado");
        assertEq(tcbHash, bytes32(0), "citacao vazia deve retornar tcbStatusHash nulo");
    }

    function _assertRejectsZeroExpectedFields(IDcapQuoteVerifier verifier, bytes memory rawQuote) internal view {
        (bool v1, bytes32 t1) = verifier.verifyQuote(rawQuote, bytes32(0), SGX_MR_ENCLAVE, SGX_MR_SIGNER);
        assertFalse(v1, "reportDataHead nulo deve falhar fechado");
        assertEq(t1, bytes32(0));

        (bool v2, bytes32 t2) = verifier.verifyQuote(rawQuote, REPORT_DATA_HEAD, bytes32(0), SGX_MR_SIGNER);
        assertFalse(v2, "mrEnclave nulo deve falhar fechado");
        assertEq(t2, bytes32(0));

        (bool v3, bytes32 t3) = verifier.verifyQuote(rawQuote, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, bytes32(0));
        assertFalse(v3, "mrSigner nulo deve falhar fechado");
        assertEq(t3, bytes32(0));
    }

    function _assertAcceptsValidQuote(
        IDcapQuoteVerifier verifier,
        bytes memory rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner,
        bytes32 expectedTcbStatusHash
    ) internal view {
        (bool valid, bytes32 tcbHash) = verifier.verifyQuote(
            rawQuote, expectedReportDataHead, expectedMrEnclave, expectedMrSigner
        );
        assertTrue(valid, "citacao valida deve ser aceita");
        assertEq(tcbHash, expectedTcbStatusHash, "tcbStatusHash deve corresponder ao vetor");
    }

    function _assertRejectsInvalidQuote(
        IDcapQuoteVerifier verifier,
        bytes memory rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) internal view {
        (bool valid, bytes32 tcbHash) = verifier.verifyQuote(
            rawQuote, expectedReportDataHead, expectedMrEnclave, expectedMrSigner
        );
        assertFalse(valid, "citacao invalida deve falhar fechado");
        assertEq(tcbHash, bytes32(0), "citacao invalida deve zerar tcbStatusHash");
    }

    function _assertRejects1BitMutations(
        IDcapQuoteVerifier verifier,
        bytes memory rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) internal view {
        _assertRejectsInvalidQuote(
            verifier, rawQuote, expectedReportDataHead ^ bytes32(uint256(1)), expectedMrEnclave, expectedMrSigner
        );
        _assertRejectsInvalidQuote(
            verifier, rawQuote, expectedReportDataHead, expectedMrEnclave ^ bytes32(uint256(1)), expectedMrSigner
        );
        _assertRejectsInvalidQuote(
            verifier, rawQuote, expectedReportDataHead, expectedMrEnclave, expectedMrSigner ^ bytes32(uint256(1))
        );
    }

    function test_mock_dcap_verifier_contract_invariants() public {
        MockDcapQuoteVerifier mockVerifier = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);

        _assertRejectsEmptyQuote(mockVerifier);
        _assertRejectsZeroExpectedFields(mockVerifier, SAMPLE_QUOTE);
        _assertAcceptsValidQuote(
            mockVerifier, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER, TCB_UP_TO_DATE
        );

        mockVerifier.setResult(false, bytes32(0), false);
        _assertRejectsInvalidQuote(mockVerifier, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        mockVerifier.setResult(true, TCB_REVOKED, false);
        _assertAcceptsValidQuote(
            mockVerifier, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER, TCB_REVOKED
        );
    }

    function test_automata_adapter_constructor_rejects_zero_address() public {
        vm.expectRevert(AutomataDcapQuoteVerifierAdapter.ZeroAddress.selector);
        new AutomataDcapQuoteVerifierAdapter(address(0));
    }

    function test_automata_adapter_sgx_v3_and_v4_golden_vectors_and_1bit_mutations() public {
        bytes memory sgxV3Output = _buildSgxVerifiedOutput(3, 0, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        MockAutomataDcapAttestation automata = new MockAutomataDcapAttestation(true, sgxV3Output);
        AutomataDcapQuoteVerifierAdapter adapter = new AutomataDcapQuoteVerifierAdapter(address(automata));

        _assertRejectsEmptyQuote(adapter);
        _assertRejectsZeroExpectedFields(adapter, SAMPLE_QUOTE);
        _assertAcceptsValidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER, TCB_UP_TO_DATE);
        _assertRejects1BitMutations(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        // SGX V4 com SwHardeningNeeded (status 1) e Revoked (status 6).
        bytes memory sgxV4Sw = _buildSgxVerifiedOutput(4, 1, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        automata.setResponse(true, sgxV4Sw, false);
        _assertAcceptsValidQuote(
            adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER, TCB_SW_HARDENING
        );

        bytes memory sgxV4Revoked = _buildSgxVerifiedOutput(4, 6, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        automata.setResponse(true, sgxV4Revoked, false);
        _assertAcceptsValidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER, TCB_REVOKED);

        // Falhas fechadas: TCB desconhecido (7), output truncado, versão inválida (2), upstream false e revert.
        bytes memory sgxUnknownTcb = _buildSgxVerifiedOutput(3, 7, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        automata.setResponse(true, sgxUnknownTcb, false);
        _assertRejectsInvalidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        automata.setResponse(true, hex"00030000000000", false);
        _assertRejectsInvalidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        bytes memory sgxBadVer = _buildSgxVerifiedOutput(2, 0, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        automata.setResponse(true, sgxBadVer, false);
        _assertRejectsInvalidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        automata.setResponse(false, sgxV3Output, false);
        _assertRejectsInvalidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        automata.setResponse(true, sgxV3Output, true);
        _assertRejectsInvalidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);
    }

    function test_automata_adapter_tdx_v4_golden_vector_and_1bit_mutations() public {
        bytes memory mrTd48 = abi.encodePacked(keccak256("tdx-mrtd-hi"), bytes16(keccak256("tdx-mrtd-lo")));
        bytes memory mrSignerSeam48 =
            abi.encodePacked(keccak256("tdx-mrsignerseam-hi"), bytes16(keccak256("tdx-mrsignerseam-lo")));
        bytes32 expectedMrTdDigest = keccak256(mrTd48);
        bytes32 expectedMrSignerSeamDigest = keccak256(mrSignerSeam48);

        bytes memory tdxOutput = _buildTdxVerifiedOutput(0, mrTd48, mrSignerSeam48, REPORT_DATA_HEAD);
        MockAutomataDcapAttestation automata = new MockAutomataDcapAttestation(true, tdxOutput);
        AutomataDcapQuoteVerifierAdapter adapter = new AutomataDcapQuoteVerifierAdapter(address(automata));

        _assertAcceptsValidQuote(
            adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, expectedMrTdDigest, expectedMrSignerSeamDigest, TCB_UP_TO_DATE
        );
        _assertRejects1BitMutations(
            adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, expectedMrTdDigest, expectedMrSignerSeamDigest
        );

        // Output TDX truncado falha fechado.
        automata.setResponse(true, new bytes(13 + 384), false);
        _assertRejectsInvalidQuote(
            adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, expectedMrTdDigest, expectedMrSignerSeamDigest
        );
    }

    function test_automata_interface_selector_is_stable() public pure {
        assertEq(
            IAutomataDcapAttestation.verifyAndAttestOnChain.selector, bytes4(keccak256("verifyAndAttestOnChain(bytes)"))
        );
    }
}
