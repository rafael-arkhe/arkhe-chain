// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {AutomataDcapQuoteVerifierAdapter} from "../src/AutomataDcapQuoteVerifierAdapter.sol";
import {IAutomataDcapAttestation} from "../src/IAutomataDcapAttestation.sol";
import {IDcapQuoteVerifier} from "../src/IDcapQuoteVerifier.sol";
import {INativeDcapCollateralRegistry} from "../src/INativeDcapCollateralRegistry.sol";
import {IP256StylusVerifier} from "../src/IP256StylusVerifier.sol";
import {NativeDcapQuoteVerifier} from "../src/NativeDcapQuoteVerifier.sol";
import {P256Verifier} from "../src/P256Verifier.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";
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

    function test_contract_accepts_golden_sgx_v3_quote() public view {
        (bool valid, bytes32 tcbStatusHash) =
            _verifier().verifyQuote(_goldenSgxV3Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
        assertTrue(valid);
        assertEq(tcbStatusHash, TCB_UP_TO_DATE);
    }

    function test_contract_accepts_golden_tdx_v4_quote() public view {
        (bool valid, bytes32 tcbStatusHash) =
            _verifier().verifyQuote(_goldenTdxV4Quote(), GOLDEN_REPORT_DATA_HEAD, GOLDEN_MR_ENCLAVE, GOLDEN_MR_SIGNER);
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
contract AutomataDcapQuoteVerifierAdapterContractTest is Test {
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
