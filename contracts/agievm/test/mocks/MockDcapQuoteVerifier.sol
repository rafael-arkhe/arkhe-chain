// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IDcapQuoteVerifier} from "../../src/IDcapQuoteVerifier.sol";

/// @title MockDcapQuoteVerifier
/// @notice Simulador exclusivo de testes Foundry para `IDcapQuoteVerifier` (proibido em produção e scripts de deploy).
contract MockDcapQuoteVerifier is IDcapQuoteVerifier {
    bool public constant IS_TEST_MOCK = true;
    bool public shouldRevert;
    bool public nextValid;
    bytes32 public nextTcbStatusHash;

    constructor(bool valid_, bytes32 tcbStatusHash_) {
        nextValid = valid_;
        nextTcbStatusHash = tcbStatusHash_;
    }

    function setResult(bool valid_, bytes32 tcbStatusHash_, bool revert_) external {
        nextValid = valid_;
        nextTcbStatusHash = tcbStatusHash_;
        shouldRevert = revert_;
    }

    function verifyQuote(
        bytes calldata rawQuote,
        bytes32 expectedReportDataHead,
        bytes32 expectedMrEnclave,
        bytes32 expectedMrSigner
    ) external view override returns (bool valid, bytes32 tcbStatusHash) {
        if (shouldRevert) {
            revert("DCAP_VERIFIER_REVERT");
        }
        if (
            rawQuote.length == 0 || expectedReportDataHead == bytes32(0) || expectedMrEnclave == bytes32(0)
                || expectedMrSigner == bytes32(0)
        ) {
            return (false, bytes32(0));
        }
        return (nextValid, nextTcbStatusHash);
    }
}
