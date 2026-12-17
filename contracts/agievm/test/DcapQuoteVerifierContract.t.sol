// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AutomataDcapQuoteAdapter} from "../src/AutomataDcapQuoteAdapter.sol";
import {IDcapQuoteVerifier} from "../src/IDcapQuoteVerifier.sol";
import {INativeDcapCollateralRegistry} from "../src/INativeDcapCollateralRegistry.sol";
import {IP256StylusVerifier} from "../src/IP256StylusVerifier.sol";
import {NativeDcapQuoteVerifier} from "../src/NativeDcapQuoteVerifier.sol";
import {P256Verifier} from "../src/P256Verifier.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
import {MockAutomataDcapAttestation} from "./mocks/MockAutomataDcapAttestation.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";

/// @notice Adaptador de teste que expõe `P256Verifier` sob a interface `IP256StylusVerifier`.
contract StylusP256TestAdapter is IP256StylusVerifier {
    P256Verifier private immutable P256;

    constructor(P256Verifier p256_) {
        P256 = p256_;
    }

    function verify(bytes32 messageHash, bytes32 r, bytes32 s, bytes32 qx, bytes32 qy)
        external
        view
        override
        returns (bool valid)
    {
        (valid,) = P256.verify(
            messageHash, abi.encodePacked(r, s), abi.encodePacked(qx, qy), ReasonCodes.SCHEME_P256_SECP256R1
        );
    }
}

/// @title DcapQuoteVerifierContractBase
/// @notice Suíte de contrato parametrizada que valida implementações de `IDcapQuoteVerifier`
///         (simulada e nativa) sobre vetores canônicos idênticos de citações Intel SGX DCAP v3 e TDX DCAP v4.
abstract contract DcapQuoteVerifierContractBase is Test {
    bytes32 internal constant GOLDEN_REPORT_DATA_HEAD =
        0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1;
    bytes32 internal constant GOLDEN_MR_ENCLAVE = 0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2;
    bytes32 internal constant GOLDEN_MR_SIGNER = 0xc3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3;

    bytes32 internal constant GOLDEN_ROOT_QX = 0x406369581223d3721d5b9023e3ad6fc410dc21e8c0be788dab6147e5c013f383;
    bytes32 internal constant GOLDEN_ROOT_QY = 0x245b4db5e7b5f3db4704e78c9ed2b39b9c25cb97fe8abaaf0e417ace6b842e0f;
    bytes32 internal constant GOLDEN_PCK_QX = 0xb7bc29d9d4e60d97955dd0045452a0748a444a1270934f798ecee210f23595a4;
    bytes32 internal constant GOLDEN_PCK_QY = 0x9fd3efe50f3bbcd3d6cdcd327be745b64e74855d85e41ec0ee75b5721e5cabcc;

    bytes6 internal constant GOLDEN_FMSPC_SGX = 0x00906ed50000;
    bytes6 internal constant GOLDEN_FMSPC_TDX = 0x00806f050000;
    bytes32 internal constant TCB_UP_TO_DATE = keccak256("UpToDate");

    /// @notice Vetor canônico Intel SGX DCAP v3 (1674 bytes, cadeia PCK Leaf -> Root CA, assinaturas P-256 low-s).
    function _goldenSgxV3Quote() internal pure returns (bytes memory) {
        return hex"030002000000000001000100939a7233f79c4ca9940a0db3957f06070000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
            hex"0000000000000000000000000000000000000000000000000000000000000000c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
            hex"c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c30000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"0000000000000000000000000000000000000000000000000000000000000000a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
            hex"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a10000000000000000000000000000000000000000000000000000000000000000"
            hex"d50400004e011b2d17d3fda5bb689a9ba1c8ee22d7ec20447cc6b07ddc9fd922e1e6af6b7ff24988b2c2baf921fcef00"
            hex"9898024524bb28399e9ca26e1353a22e896f3c97bdd8fcdb122f29d5c3bbba3866f7789f30f5232f77ab9ee0205ea871"
            hex"15dc318558688d5fa7c0d3839024bdaeaeda0a535607c08f045a5ec1a533e705c2dca316000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000054139a982a7b01dae136f8f663d4d88664fed050322814fa2e62f1f3"
            hex"e25df7d200000000000000000000000000000000000000000000000000000000000000009b9f83954b80afb36904b7ed"
            hex"10b2baf3055c631ceda234149354c5e8645c24c7061a9211142268c2b291c27521eceabbefa86d923e040ed12e1c9e17"
            hex"e6a272cb100041524b48452d51452d415554482d563305007d020000308201523081f9a003020102020203e9300a0608"
            hex"2a8648ce3d040302301d311b301906035504030c1241726b6865205347582050434b204c656166301e170d3236303130"
            hex"313030303030305a170d3335303130313030303030305a301d311b301906035504030c1241726b686520534758205043"
            hex"4b204c6561663059301306072a8648ce3d020106082a8648ce3d03010703420004b7bc29d9d4e60d97955dd0045452a0"
            hex"748a444a1270934f798ecee210f23595a49fd3efe50f3bbcd3d6cdcd327be745b64e74855d85e41ec0ee75b5721e5cab"
            hex"cca3293027302506092a864886f84d010d01041830163014060a2a864886f84d010d0104040600906ed50000300a0608"
            hex"2a8648ce3d0403020348003045022100874910bdb3ad6a07e9c4f4de4a4f846653ccd4e0344f0be4347ff9ea49b4bb28"
            hex"0220445b7eda72fd12daadb67eb3065d8f28ab5fae4dd5d0aa31dcc4673d9033fe7d308201233081cba0030201020201"
            hex"01300a06082a8648ce3d040302301c311a301806035504030c1141726b68652053475820526f6f74204341301e170d32"
            hex"36303130313030303030305a170d3335303130313030303030305a301c311a301806035504030c1141726b6865205347"
            hex"5820526f6f742043413059301306072a8648ce3d020106082a8648ce3d03010703420004406369581223d3721d5b9023"
            hex"e3ad6fc410dc21e8c0be788dab6147e5c013f383245b4db5e7b5f3db4704e78c9ed2b39b9c25cb97fe8abaaf0e417ace"
            hex"6b842e0f300a06082a8648ce3d040302034700304402207ba3a61766ccfa59704ac5fef335ba6090224c4e962a1c4118"
            hex"cea9b0207ea46402204d22ee8f931848103fdd1028a0a6bcce58a5019dc96266994a78f337cb8976b7";
    }

    /// @notice Vetor canônico Intel TDX DCAP v4 (2181 bytes, cadeia PCK Leaf -> Platform CA -> Root CA, P-256 low-s).
    function _goldenTdxV4Quote() internal pure returns (bytes memory) {
        return hex"040002008100000001000100939a7233f79c4ca9940a0db3957f06070000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
            hex"00000000000000000000000000000000000000000000000000000000000000000000000000000000b2b2b2b2b2b2b2b2"
            hex"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000000000000000000000000000000000000000000000000000a1a1a1a1a1a1a1a1"
            hex"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1000000000000000000000000000000000000000000000000"
            hex"00000000000000000a0600004038d49ff0574be37b25f4776c6af1fac1efb70726a9929dad1931691e1738f96c058913"
            hex"e9ddf5996898bde9a6e1af9106136a92f3807ea6d83f166a47725aacbdd8fcdb122f29d5c3bbba3866f7789f30f5232f"
            hex"77ab9ee0205ea87115dc318558688d5fa7c0d3839024bdaeaeda0a535607c08f045a5ec1a533e705c2dca31606008405"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000000000000000000000000000000000000000d0d3a8d9de7d31200cb2a7fa2bb5"
            hex"d6a933bde8c2e2eb65a521a360edb1b5dc5d000000000000000000000000000000000000000000000000000000000000"
            hex"0000168b299bd1347450aba3e5f1c5463af9e8a2d0e45354ceddfd901f94cfc598632cca9c2a98ffc5454abda99a8b6e"
            hex"abe179f53130a72fd0abba54b8894b16c11d0f0041524b48452d5444582d51452d56340500ad030000308201513081f9"
            hex"a003020102020207d1300a06082a8648ce3d040302301d311b301906035504030c1241726b6865205444582050434b20"
            hex"4c656166301e170d3236303130313030303030305a170d3335303130313030303030305a301d311b301906035504030c"
            hex"1241726b6865205444582050434b204c6561663059301306072a8648ce3d020106082a8648ce3d03010703420004b7bc"
            hex"29d9d4e60d97955dd0045452a0748a444a1270934f798ecee210f23595a49fd3efe50f3bbcd3d6cdcd327be745b64e74"
            hex"855d85e41ec0ee75b5721e5cabcca3293027302506092a864886f84d010d01041830163014060a2a864886f84d010d01"
            hex"04040600806f050000300a06082a8648ce3d040302034700304402204498933f234b3d2eb30cfa1b134cc566280e4ccd"
            hex"1f2356214dc0b05702fbabd5022019a67a237c916005f496f8797f541205feca169a8c2050bccab23d7e280d1ff03082"
            hex"012d3081d4a003020102020200c8300a06082a8648ce3d0403023020311e301c06035504030c1541726b686520544458"
            hex"20506c6174666f726d204341301e170d3236303130313030303030305a170d3335303130313030303030305a3020311e"
            hex"301c06035504030c1541726b68652054445820506c6174666f726d2043413059301306072a8648ce3d020106082a8648"
            hex"ce3d03010703420004791718445792730f5d72b8c7947d25b9cf88b4f01da3e646f08ede46b733ae6ab2aa86de505110"
            hex"6c5015594835ca3d6c3eee8758991ec5b00e31d8b13808686b300a06082a8648ce3d0403020348003045022100dcbc3f"
            hex"89700930203b201d624bcaa95fdd11f84e290763f77289bcb00fe8b3a802206096db07eff7f81ef89f43c32fe036e132"
            hex"d9869ef5f9386c6f86c82b3c0f9565308201233081cba003020102020101300a06082a8648ce3d040302301c311a3018"
            hex"06035504030c1141726b68652053475820526f6f74204341301e170d3236303130313030303030305a170d3335303130"
            hex"313030303030305a301c311a301806035504030c1141726b68652053475820526f6f742043413059301306072a8648ce"
            hex"3d020106082a8648ce3d03010703420004406369581223d3721d5b9023e3ad6fc410dc21e8c0be788dab6147e5c013f3"
            hex"83245b4db5e7b5f3db4704e78c9ed2b39b9c25cb97fe8abaaf0e417ace6b842e0f300a06082a8648ce3d040302034700"
            hex"304402200918bf1f5dd28b5ecdcd7ae7228e4593939271cb137148295e16913747a2a85702203a1cd6418bf8e53d20d9"
            hex"a4cbd5d0fcdbcc3474a7aa729ec2e1ad0ae15654a31f";
    }

    function _verifier() internal view virtual returns (IDcapQuoteVerifier);
    function _invalidateCollateralOrState() internal virtual;

    /// @notice Hash canônico de 48 bytes esperado para `MRTD` em citações TDX v4 (`keccak256(mrTd48)`).
    function _expectedTdxMrEnclave() internal pure virtual returns (bytes32) {
        return keccak256(abi.encodePacked(GOLDEN_MR_ENCLAVE, bytes16(0)));
    }

    /// @notice Hash canônico de 48 bytes esperado para `MRSIGNERSEAM` em citações TDX v4 (`keccak256(mrSignerSeam48)`).
    function _expectedTdxMrSigner() internal pure virtual returns (bytes32) {
        return keccak256(abi.encodePacked(GOLDEN_MR_SIGNER, bytes16(0)));
    }

    /// @notice Constrói uma citação Intel SGX DCAP v3 contendo assinatura ECDSA-P256 `high-s` (`s > P256_HALF_N`),
    ///         representativa de ~93,75% das citações emitidas por hardware Intel real.
    function _goldenSgxV3HighSQuote() internal pure returns (bytes memory quote) {
        quote = _goldenSgxV3Quote();
        // Substitui o componente `s` da assinatura da citação (offset 436 + 32 = 468..500) por `P256_N - s` (high-s).
        uint256 p256N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
        uint256 lowS;
        assembly {
            lowS := mload(add(add(quote, 0x20), 468))
        }
        uint256 highS = p256N - lowS;
        assembly {
            mstore(add(add(quote, 0x20), 468), highS)
        }
    }

    function test_contract_accepts_golden_sgx_v3_quote() public view {
        (bool valid, bytes32 tcbStatusHash) =
            _verifier().verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertTrue(valid);
        assertEq(tcbStatusHash, TCB_UP_TO_DATE);
    }

    function test_contract_accepts_golden_tdx_v4_quote() public view {
        (bool valid, bytes32 tcbStatusHash) = _verifier()
            .verifyQuote(_goldenTdxV4Quote(), GOLDEN_REPORT_DATA_HEAD, _expectedTdxMrEnclave(), _expectedTdxMrSigner());
        assertTrue(valid);
        assertEq(tcbStatusHash, TCB_UP_TO_DATE);
    }

    function test_contract_rejects_empty_quote() public view {
        (bool valid, bytes32 tcbStatusHash) =
            _verifier().verifyQuote("", GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(valid);
        assertEq(tcbStatusHash, bytes32(0));
    }

    function test_contract_rejects_zero_expected_bindings() public view {
        bytes memory quote = _goldenSgxV3Quote();

        (bool v1,) = _verifier().verifyQuote(quote, bytes32(0), GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v1);

        (bool v2,) = _verifier().verifyQuote(quote, GOLDEN_REPORT_DATA_HEAD, bytes32(0), GOLDEN_MR_SIGNER);
        assertFalse(v2);

        (bool v3,) = _verifier().verifyQuote(quote, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, bytes32(0));
        assertFalse(v3);
    }

    function test_contract_rejects_when_collateral_or_state_invalidated() public {
        _invalidateCollateralOrState();
        (bool valid,) =
            _verifier().verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(valid);
    }
}

/// @title MockDcapQuoteVerifierContractTest
/// @notice Executa o contrato parametrizado `IDcapQuoteVerifier` contra `MockDcapQuoteVerifier`.
contract MockDcapQuoteVerifierContractTest is DcapQuoteVerifierContractBase {
    MockDcapQuoteVerifier private mockVerifier;

    function setUp() public {
        vm.warp(1_800_000_000);
        mockVerifier = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
    }

    function _verifier() internal view override returns (IDcapQuoteVerifier) {
        return mockVerifier;
    }

    function _invalidateCollateralOrState() internal override {
        mockVerifier.setResult(false, TCB_UP_TO_DATE, false);
    }
}

/// @title NativeDcapQuoteVerifierContractTest
/// @notice Executa o contrato parametrizado `IDcapQuoteVerifier` contra `NativeDcapQuoteVerifier`
///         e valida mutações de 1 bit, revogação PCK, expiração de colateral e despacho `IP256StylusVerifier`.
contract NativeDcapQuoteVerifierContractTest is DcapQuoteVerifierContractBase {
    P256Verifier private p256;
    NativeDcapQuoteVerifier private nativeVerifier;
    uint64 private expiry;

    function setUp() public {
        vm.warp(1_800_000_000);
        expiry = uint64(block.timestamp + 30 days);

        p256 = new P256Verifier();
        // Garante fallback em Solidity puro por padrão (0x0100 ausente).
        vm.etch(address(0x0100), "");

        nativeVerifier = new NativeDcapQuoteVerifier(address(this), address(p256), address(0));
        nativeVerifier.pinRootCaKey(GOLDEN_ROOT_QX, GOLDEN_ROOT_QY, expiry, true);
        nativeVerifier.setFmspcTcbStatus(GOLDEN_FMSPC_SGX, TCB_UP_TO_DATE, expiry, true);
        nativeVerifier.setFmspcTcbStatus(GOLDEN_FMSPC_TDX, TCB_UP_TO_DATE, expiry, true);
    }

    function _verifier() internal view override returns (IDcapQuoteVerifier) {
        return nativeVerifier;
    }

    function _invalidateCollateralOrState() internal override {
        nativeVerifier.setPckRevocation(keccak256(abi.encodePacked(GOLDEN_PCK_QX, GOLDEN_PCK_QY)), true, expiry);
    }

    function _expectedTdxMrEnclave() internal pure override returns (bytes32) {
        return GOLDEN_MR_ENCLAVE;
    }

    function _expectedTdxMrSigner() internal pure override returns (bytes32) {
        return GOLDEN_MR_SIGNER;
    }

    function test_native_rejects_1bit_mutation_in_quote_signature_qe_report_and_body_fields() public view {
        bytes memory sgxQuote = _goldenSgxV3Quote();

        // 1. Mutação de 1 bit na assinatura da citação (offset 436)
        bytes memory badQuoteSig = abi.encodePacked(sgxQuote);
        badQuoteSig[436] ^= 0x01;
        (bool v1,) =
            nativeVerifier.verifyQuote(badQuoteSig, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v1);

        // 2. Mutação de 1 bit no QE report (offset 436 + 128 + 10 = 574)
        bytes memory badQeReport = abi.encodePacked(sgxQuote);
        badQeReport[574] ^= 0x01;
        (bool v2,) =
            nativeVerifier.verifyQuote(badQeReport, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v2);

        // 3. Mutação de 1 bit em reportData (offset 48 + 320 = 368)
        bytes memory badReportData = abi.encodePacked(sgxQuote);
        badReportData[368] ^= 0x01;
        (bool v3,) =
            nativeVerifier.verifyQuote(badReportData, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v3);

        // 4. Mutação de 1 bit em mrEnclave (offset 48 + 64 = 112)
        bytes memory badMrEnclave = abi.encodePacked(sgxQuote);
        badMrEnclave[112] ^= 0x01;
        (bool v4,) =
            nativeVerifier.verifyQuote(badMrEnclave, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v4);

        // 5. Mutação de 1 bit em mrSigner (offset 48 + 128 = 176)
        bytes memory badMrSigner = abi.encodePacked(sgxQuote);
        badMrSigner[176] ^= 0x01;
        (bool v5,) =
            nativeVerifier.verifyQuote(badMrSigner, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v5);

        // 6. Mutação de 1 bit na assinatura do certificado PCK Leaf (próximo ao fim da cadeia)
        bytes memory badPckCert = abi.encodePacked(sgxQuote);
        badPckCert[1100] ^= 0x01;
        (bool v6,) =
            nativeVerifier.verifyQuote(badPckCert, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v6);

        // 7. Bytes extras ao final da citação devem falhar fechado
        bytes memory trailing = abi.encodePacked(sgxQuote, bytes1(0x00));
        (bool v7,) = nativeVerifier.verifyQuote(trailing, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(v7);
    }

    function test_native_rejects_expired_root_ca_and_expired_tcb_and_revoked_pck() public {
        bytes memory sgxQuote = _goldenSgxV3Quote();
        bytes memory tdxQuote = _goldenTdxV4Quote();

        // Expiração estrita de colateral (após expiry) rejeita SGX e TDX.
        vm.warp(expiry + 1);
        (bool expiredSgx,) =
            nativeVerifier.verifyQuote(sgxQuote, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        (bool expiredTdx,) =
            nativeVerifier.verifyQuote(tdxQuote, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(expiredSgx);
        assertFalse(expiredTdx);

        // Restaura tempo válido e revoga chave PCK Leaf -> rejeita ambos.
        vm.warp(expiry - 10);
        bytes32 pckHash = keccak256(abi.encodePacked(GOLDEN_PCK_QX, GOLDEN_PCK_QY));
        nativeVerifier.setPckRevocation(pckHash, true, 0);
        assertTrue(nativeVerifier.isPckRevoked(pckHash));

        (bool revSgx,) =
            nativeVerifier.verifyQuote(sgxQuote, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        (bool revTdx,) =
            nativeVerifier.verifyQuote(tdxQuote, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(revSgx);
        assertFalse(revTdx);
    }

    function test_native_verifies_via_stylus_p256_verifier_and_enforces_governance_guards() public {
        StylusP256TestAdapter stylusAdapter = new StylusP256TestAdapter(p256);
        nativeVerifier.setP256Verifiers(address(p256), address(stylusAdapter));

        (bool validSgx, bytes32 tcbSgx) = nativeVerifier.verifyQuote(
            _goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER
        );
        assertTrue(validSgx);
        assertEq(tcbSgx, TCB_UP_TO_DATE);

        (bool validTdx, bytes32 tcbTdx) = nativeVerifier.verifyQuote(
            _goldenTdxV4Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER
        );
        assertTrue(validTdx);
        assertEq(tcbTdx, TCB_UP_TO_DATE);

        // Governança rejeita chamador não autorizado e parâmetros nulos/expirados.
        vm.prank(address(0xBEEF));
        vm.expectRevert(INativeDcapCollateralRegistry.Unauthorized.selector);
        nativeVerifier.setFmspcTcbStatus(GOLDEN_FMSPC_SGX, TCB_UP_TO_DATE, expiry, true);

        vm.expectRevert(INativeDcapCollateralRegistry.InvalidExpiry.selector);
        nativeVerifier.pinRootCaKey(GOLDEN_ROOT_QX, GOLDEN_ROOT_QY, uint64(block.timestamp), true);

        vm.expectRevert(INativeDcapCollateralRegistry.ZeroAddress.selector);
        nativeVerifier.setP256Verifiers(address(0), address(stylusAdapter));
    }
}

/// @title AutomataDcapQuoteAdapterContractTest
/// @notice Executa o contrato parametrizado `IDcapQuoteVerifier` contra `AutomataDcapQuoteAdapter`
///         e valida aceitação de assinaturas `high-s` e bloqueio fail-closed de `DEBUG`, expiração X.509,
///         revogação CRL, identidade QE inválida e mutações nos 16 bytes finais de `MRTD`/`MRSIGNERSEAM`.
contract AutomataDcapQuoteAdapterContractTest is DcapQuoteVerifierContractBase {
    MockAutomataDcapAttestation private automataMock;
    AutomataDcapQuoteAdapter private adapter;

    function setUp() public {
        vm.warp(1_800_000_000);
        automataMock = new MockAutomataDcapAttestation();
        adapter = new AutomataDcapQuoteAdapter(address(this), address(automataMock), address(0x50CC), 5_000_000, false);
    }

    function _verifier() internal view override returns (IDcapQuoteVerifier) {
        return adapter;
    }

    function _invalidateCollateralOrState() internal override {
        automataMock.setRejectRevokedCrl(true);
    }

    /// @notice Critério de aceitação: bloqueia `DEBUG` (SGX e TDX), expiração X.509, CRL, QE inválido
    ///         e mutação nos 16 bytes finais das medições TDX de 48 bytes (`MRTD` e `MRSIGNERSEAM`),
    ///         enquanto aceita citações reais com assinatura P-256 `high-s`.
    function test_automata_adapter_rejects_debug_expired_and_tdx_tail_mutation() public {
        // 1. Citação SGX v3 com assinatura P-256 high-s deve ser aceita pelo adaptador Automata.
        (bool highSOk, bytes32 highSTcb) =
            adapter.verifyQuote(_goldenSgxV3HighSQuote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertTrue(highSOk, "adaptador Automata deve aceitar citacao SGX v3 com assinatura high-s");
        assertEq(highSTcb, TCB_UP_TO_DATE);

        // 2. Enclave SGX com bit DEBUG (offset 48 + 48 = 96, bit 1 = 0x02) deve falhar fechado.
        bytes memory sgxDebugQuote = _goldenSgxV3Quote();
        sgxDebugQuote[96] = bytes1(uint8(sgxDebugQuote[96]) | 0x02);
        (bool sgxDebugOk, bytes32 sgxDebugTcb) =
            adapter.verifyQuote(sgxDebugQuote, GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(sgxDebugOk, "adaptador deve rejeitar enclave SGX com bit DEBUG ativo");
        assertEq(sgxDebugTcb, bytes32(0));

        // 3. TD TDX v4 com bit DEBUG (offset 48 + 120 = 168, bit 0 = 0x01) deve falhar fechado.
        bytes memory tdxDebugQuote = _goldenTdxV4Quote();
        tdxDebugQuote[168] = bytes1(uint8(tdxDebugQuote[168]) | 0x01);
        (bool tdxDebugOk, bytes32 tdxDebugTcb) =
            adapter.verifyQuote(tdxDebugQuote, GOLDEN_REPORT_DATA_HEAD, _expectedTdxMrEnclave(), _expectedTdxMrSigner());
        assertFalse(tdxDebugOk, "adaptador deve rejeitar TD TDX com bit DEBUG ativo");
        assertEq(tdxDebugTcb, bytes32(0));

        // 4. Mutação de 1 bit nos 16 bytes finais de MRTD (48 bytes em 48 + 136..184 -> byte 231) falha fechado.
        bytes memory mutatedMrTdTail = _goldenTdxV4Quote();
        mutatedMrTdTail[48 + 136 + 47] ^= 0x01;
        (bool mrTdTailOk,) = adapter.verifyQuote(
            mutatedMrTdTail, GOLDEN_REPORT_DATA_HEAD, _expectedTdxMrEnclave(), _expectedTdxMrSigner()
        );
        assertFalse(mrTdTailOk, "mutacao nos 16 bytes finais de MRTD deve falhar fechado");

        // 5. Mutação de 1 bit nos 16 bytes finais de MRSIGNERSEAM (48 bytes em 48 + 64..112 -> byte 159) falha fechado.
        bytes memory mutatedMrSignerTail = _goldenTdxV4Quote();
        mutatedMrSignerTail[48 + 64 + 47] ^= 0x01;
        (bool mrSignerTailOk,) = adapter.verifyQuote(
            mutatedMrSignerTail, GOLDEN_REPORT_DATA_HEAD, _expectedTdxMrEnclave(), _expectedTdxMrSigner()
        );
        assertFalse(mrSignerTailOk, "mutacao nos 16 bytes finais de MRSIGNERSEAM deve falhar fechado");

        // 6. Certificado X.509 expirado na Automata falha fechado.
        automataMock.setRejectExpiredCert(true);
        (bool expiredOk,) =
            adapter.verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(expiredOk, "certificado X.509 expirado deve falhar fechado");
        automataMock.setRejectExpiredCert(false);

        // 7. Certificado PCK revogado via CRL na Automata falha fechado.
        automataMock.setRejectRevokedCrl(true);
        (bool revokedOk,) =
            adapter.verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(revokedOk, "certificado PCK revogado via CRL deve falhar fechado");
        automataMock.setRejectRevokedCrl(false);

        // 8. Identidade de QE Report inválida na Automata falha fechado.
        automataMock.setRejectInvalidQeIdentity(true);
        (bool badQeOk,) =
            adapter.verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(badQeOk, "QE Identity invalida deve falhar fechado");
        automataMock.setRejectInvalidQeIdentity(false);

        // 9. Reversão da Automata e status TCB não reconhecido falham fechado.
        automataMock.setShouldRevert(true);
        (bool revOk,) =
            adapter.verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(revOk, "reversao da Automata deve falhar fechado");
        automataMock.setShouldRevert(false);

        automataMock.setTcbStatus(7); // TCB_UNRECOGNIZED
        (bool unknownTcbOk,) =
            adapter.verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertFalse(unknownTcbOk, "status TCB nao reconhecido deve falhar fechado");
        automataMock.setTcbStatus(4); // TCB_OUT_OF_DATE
        (bool outOfDateOk, bytes32 outOfDateHash) =
            adapter.verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertTrue(outOfDateOk);
        assertEq(outOfDateHash, keccak256("OutOfDate"));

        // 10. Guardas de governança rejeitam chamador não autorizado e parâmetros inválidos.
        vm.prank(address(0xBEEF));
        vm.expectRevert(AutomataDcapQuoteAdapter.Unauthorized.selector);
        adapter.setVerifyGasCap(2_000_000);

        vm.expectRevert(AutomataDcapQuoteAdapter.InvalidGasCap.selector);
        adapter.setVerifyGasCap(50_000);

        vm.expectRevert(AutomataDcapQuoteAdapter.ZeroAddress.selector);
        adapter.setAutomataAttestation(address(0), true);
    }
}
