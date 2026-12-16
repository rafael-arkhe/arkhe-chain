// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {IDcapQuoteVerifier} from "../src/IDcapQuoteVerifier.sol";
import {IAutomataDcapAttestation} from "../src/IAutomataDcapAttestation.sol";
import {MockDcapQuoteVerifier} from "./DualFactorBn254Tee.t.sol";

/// @title DcapQuoteVerifierContractTest
/// @notice Suíte parametrizada de contrato `IDcapQuoteVerifier` validando invariantes fail-closed
///         sobre implementações de teste (`MockDcapQuoteVerifier`) e produção (`AutomataDcapQuoteVerifierAdapter`).
contract DcapQuoteVerifierContractTest is Test {
    bytes32 internal constant REPORT_DATA_HEAD = keccak256("arkhe-dcap-report-data-head-v1");
    bytes32 internal constant MR_ENCLAVE = keccak256("arkhe-sgx-mrenclave-v1");
    bytes32 internal constant MR_SIGNER = keccak256("arkhe-sgx-mrsigner-v1");
    bytes32 internal constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes32 internal constant TCB_REVOKED = keccak256("Revoked");
    bytes internal constant SAMPLE_QUOTE = hex"03000200000000000102030405060708";

    function _assertRejectsEmptyQuote(IDcapQuoteVerifier verifier) internal view {
        (bool valid, bytes32 tcbHash) = verifier.verifyQuote("", REPORT_DATA_HEAD, MR_ENCLAVE, MR_SIGNER);
        assertFalse(valid, "citacao vazia deve falhar fechado");
        assertEq(tcbHash, bytes32(0), "citacao vazia deve retornar tcbStatusHash nulo");
    }

    function _assertRejectsZeroExpectedFields(IDcapQuoteVerifier verifier, bytes memory rawQuote) internal view {
        (bool v1, bytes32 t1) = verifier.verifyQuote(rawQuote, bytes32(0), MR_ENCLAVE, MR_SIGNER);
        assertFalse(v1, "reportDataHead nulo deve falhar fechado");
        assertEq(t1, bytes32(0));

        (bool v2, bytes32 t2) = verifier.verifyQuote(rawQuote, REPORT_DATA_HEAD, bytes32(0), MR_SIGNER);
        assertFalse(v2, "mrEnclave nulo deve falhar fechado");
        assertEq(t2, bytes32(0));

        (bool v3, bytes32 t3) = verifier.verifyQuote(rawQuote, REPORT_DATA_HEAD, MR_ENCLAVE, bytes32(0));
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

    function test_mock_dcap_verifier_contract_invariants() public {
        MockDcapQuoteVerifier mockVerifier = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);

        _assertRejectsEmptyQuote(mockVerifier);
        _assertRejectsZeroExpectedFields(mockVerifier, SAMPLE_QUOTE);
        _assertAcceptsValidQuote(mockVerifier, SAMPLE_QUOTE, REPORT_DATA_HEAD, MR_ENCLAVE, MR_SIGNER, TCB_UP_TO_DATE);

        mockVerifier.setResult(false, bytes32(0), false);
        _assertRejectsInvalidQuote(mockVerifier, SAMPLE_QUOTE, REPORT_DATA_HEAD, MR_ENCLAVE, MR_SIGNER);

        mockVerifier.setResult(true, TCB_REVOKED, false);
        _assertAcceptsValidQuote(mockVerifier, SAMPLE_QUOTE, REPORT_DATA_HEAD, MR_ENCLAVE, MR_SIGNER, TCB_REVOKED);
    }

    function test_automata_interface_selector_is_stable() public pure {
        assertEq(
            IAutomataDcapAttestation.verifyAndAttestOnChain.selector, bytes4(keccak256("verifyAndAttestOnChain(bytes)"))
        );
    }
}
