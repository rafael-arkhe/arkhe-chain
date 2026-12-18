// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {Test} from "forge-std/Test.sol";
import {DeployStage3} from "../script/DeployStage3.s.sol";
import {AutomataDcapQuoteAdapter} from "../src/AutomataDcapQuoteAdapter.sol";
import {IAutomataDcapAttestation} from "../src/IAutomataDcapAttestation.sol";
import {IDcapQuoteVerifier} from "../src/IDcapQuoteVerifier.sol";
import {MockAutomataDcapAttestation} from "./mocks/MockAutomataDcapAttestation.sol";
import {MockDcapQuoteVerifier} from "./mocks/MockDcapQuoteVerifier.sol";

/// @title DcapQuoteVerifierContractBase
/// @notice Suíte de contrato parametrizada que valida implementações de `IDcapQuoteVerifier`
///         (simulada e adaptador Automata) sobre vetores canônicos idênticos de citações Intel SGX DCAP v3 e TDX DCAP v4.
abstract contract DcapQuoteVerifierContractBase is Test {
    uint32 internal constant TEE_TYPE_SGX = 0x00000000;
    uint32 internal constant TEE_TYPE_TDX = 0x00000081;

    bytes32 internal constant GOLDEN_REPORT_DATA_HEAD =
        0xa1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1;
    bytes32 internal constant GOLDEN_MR_ENCLAVE = 0xb2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2;
    bytes32 internal constant GOLDEN_MR_SIGNER = 0xc3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3;
    // keccak256 sobre os 48 bytes completos de MRTD e MRSIGNERSEAM do vetor canônico TDX v4
    bytes32 internal constant GOLDEN_TDX_MR_ENCLAVE =
        0x9f5288ac17eb45429ead4fee13fa6101882bef402fb65600b35bcd87b18c21a1;
    bytes32 internal constant GOLDEN_TDX_MR_SIGNER = 0xa42c182bc4d03248d740396c74679b3db05523b8953847af9f7a31303c53994c;

    bytes32 internal constant GOLDEN_ROOT_QX = 0x7a9837b9a369f2b7d72bed3f74a53a5168ad04c4b8629fed77ab076a623e00bb;
    bytes32 internal constant GOLDEN_ROOT_QY = 0xe1b08674a0353dcf830cb2368cd6702bb9ef715b854eff592bc3952d811666cf;
    bytes32 internal constant GOLDEN_PCK_QX = 0x19ea0ac928a7b6f5621944d3734ca6957d5cdf5a25511dc8708ddc88d479914c;
    bytes32 internal constant GOLDEN_PCK_QY = 0x00760b51f3f82a16882a613141056a0b038379fbb11b8b5c30ff151a0722f5ff;

    bytes32 internal constant GOLDEN_QE_MRSIGNER_SGX =
        0xd4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4;
    uint16 internal constant GOLDEN_QE_ISVPRODID_SGX = 1;
    uint16 internal constant GOLDEN_QE_ISVSVN_SGX = 7;

    bytes32 internal constant GOLDEN_QE_MRSIGNER_TDX =
        0xe5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5;
    uint16 internal constant GOLDEN_QE_ISVPRODID_TDX = 2;
    uint16 internal constant GOLDEN_QE_ISVSVN_TDX = 8;

    bytes6 internal constant GOLDEN_FMSPC_SGX = 0x00906ed50000;
    bytes6 internal constant GOLDEN_FMSPC_TDX = 0x00806f050000;
    bytes32 internal constant TCB_UP_TO_DATE = keccak256("UpToDate");

    /// @notice Vetores canônicos Intel SGX DCAP v3 e TDX DCAP v4 (cadeias X.509 válidas com BasicConstraints,
    ///         issuer/subject encadeados, validity vigente, QE Identity e medições TDX de 48 bytes).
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
            hex"f70400006bf6e95c9e7e7a408ab38b61b6c017958c0b4e926567f2bb7275ff65faa36fa2146aec88479c04ef293f6713"
            hex"639813a270b35377c4e7b0742cd879956708c91b66d451cad543035b618bfa5b9c22aa79021f0cf0092d9a84b077472d"
            hex"25a79a686f50972034e21a52a62bef43f7d98c3540091f14b64a5cc49016291468c61a13000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"0000000000000000000000000000000000000000d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
            hex"d4d4d4d40000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000100070000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"0000000000000000000000000000000000000000fb2dc5d39a93dedafcd9e53dae758f93d86eb918c5c58262747d7397"
            hex"8aa008040000000000000000000000000000000000000000000000000000000000000000b0efdc3793a418a5452546b1"
            hex"c66c229d902c065b37813736f3ee5ee323396b2544cb6379da3b9c8db4e9510aaf4cd3775d4e426066536755ce2859bc"
            hex"adeb04bc100041524b48452d51452d415554482d563305009f0200003082015f30820106a003020102020203e9300a06"
            hex"082a8648ce3d040302301c311a301806035504030c1141726b68652053475820526f6f74204341301e170d3236303130"
            hex"313030303030305a170d3335303130313030303030305a301d311b301906035504030c1241726b686520534758205043"
            hex"4b204c6561663059301306072a8648ce3d020106082a8648ce3d0301070342000419ea0ac928a7b6f5621944d3734ca6"
            hex"957d5cdf5a25511dc8708ddc88d479914c00760b51f3f82a16882a613141056a0b038379fbb11b8b5c30ff151a0722f5"
            hex"ffa3373035300c0603551d130101ff04023000302506092a864886f84d010d01041830163014060a2a864886f84d010d"
            hex"0104040600906ed50000300a06082a8648ce3d040302034700304402201651843abb814acbd9bccbb1e2cb03a48f0edd"
            hex"e71688c2d51e68a9072bbc5e5b02201ff42388cdf9e06953223f273b94e9ff9356d63de87f7b15a50c27d7a2bbaaaf30"
            hex"8201383081e0a003020102020101300a06082a8648ce3d040302301c311a301806035504030c1141726b686520534758"
            hex"20526f6f74204341301e170d3236303130313030303030305a170d3335303130313030303030305a301c311a30180603"
            hex"5504030c1141726b68652053475820526f6f742043413059301306072a8648ce3d020106082a8648ce3d030107034200"
            hex"047a9837b9a369f2b7d72bed3f74a53a5168ad04c4b8629fed77ab076a623e00bbe1b08674a0353dcf830cb2368cd670"
            hex"2bb9ef715b854eff592bc3952d811666cfa3133011300f0603551d130101ff040530030101ff300a06082a8648ce3d04"
            hex"030203470030440220795d2cbd1c5d98943ecec2d7135a44f42ec85c7c4781e9aa4a8be3b07839ecaa02201f47ccd9ac"
            hex"a6531ddc2c8ea2146ca58aee063bb067677cce011d9c2dfe60f0ca";
    }

    function _goldenTdxV4Quote() internal pure returns (bytes memory) {
        return hex"040002008100000001000100939a7233f79c4ca9940a0db3957f06070000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
            hex"aabbccddeeff00112233445566778899000000000000000000000000000000000000000000000000b2b2b2b2b2b2b2b2"
            hex"b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2112233445566778899aabbccddeeff010000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000000000000000000000000000000000000000000000000000a1a1a1a1a1a1a1a1"
            hex"a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1000000000000000000000000000000000000000000000000"
            hex"000000000000000041060000c306c3ca11b50ae4c8e34c0426b1b7ad4c5cd604d31fd9bb7ff1caabedba8faa2ac0c4ef"
            hex"e23eabb03b0c19bfc87a29a15ba6faac00dfee88fd7560697d211ab366d451cad543035b618bfa5b9c22aa79021f0cf0"
            hex"092d9a84b077472d25a79a686f50972034e21a52a62bef43f7d98c3540091f14b64a5cc49016291468c61a130600bb05"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000000000000000000000000000000000000000e5e5e5e5e5e5e5e5e5e5e5e5e5e5"
            hex"e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
            hex"000000000000000000000000000000000000020008000000000000000000000000000000000000000000000000000000"
            hex"00000000000000000000000000000000000000000000000000000000000000000000a06e9b58e4990e798221f1cad6e9"
            hex"f6f50cd9807c2908f3fdb60e7f6963f6aa07000000000000000000000000000000000000000000000000000000000000"
            hex"000085cbf69ff6987f33c3db3c7ffccd4d873dc010a31173bb72a5b9d45f06b7d6023b21c1f04a080403271d031be5ab"
            hex"79cb02e4c522c9077cb46f5fedaf9ba9b7720f0041524b48452d5444582d51452d56340500e403000030820163308201"
            hex"0aa003020102020207d1300a06082a8648ce3d0403023020311e301c06035504030c1541726b68652054445820506c61"
            hex"74666f726d204341301e170d3236303130313030303030305a170d3335303130313030303030305a301d311b30190603"
            hex"5504030c1241726b6865205444582050434b204c6561663059301306072a8648ce3d020106082a8648ce3d0301070342"
            hex"000419ea0ac928a7b6f5621944d3734ca6957d5cdf5a25511dc8708ddc88d479914c00760b51f3f82a16882a61314105"
            hex"6a0b038379fbb11b8b5c30ff151a0722f5ffa3373035300c0603551d130101ff04023000302506092a864886f84d010d"
            hex"01041830163014060a2a864886f84d010d0104040600806f050000300a06082a8648ce3d040302034700304402203047"
            hex"afd6f7f1f3220945a84b6e5049a8c631c7035e88360964c21980dcc5a3b302205fb5e7275b4d6a46cef74a19ad5b3250"
            hex"e7dab26fe7d8cb3b1db3314e5850ef073082013d3081e5a003020102020200c8300a06082a8648ce3d040302301c311a"
            hex"301806035504030c1141726b68652053475820526f6f74204341301e170d3236303130313030303030305a170d333530"
            hex"3130313030303030305a3020311e301c06035504030c1541726b68652054445820506c6174666f726d20434130593013"
            hex"06072a8648ce3d020106082a8648ce3d0301070342000403d3c6b0dc2db79ad16f55d71748d6df96b8ae18e17fe4a35d"
            hex"68260439b6222abe5a08b409869fffae40f30b4d9b00904ceb7fd9bb070a623716a6540cb98e41a3133011300f060355"
            hex"1d130101ff040530030101ff300a06082a8648ce3d040302034700304402205c78b5081aed43777b1794e18d0f0e4c38"
            hex"025e34dafde0f6bbf6e0bdf92b9c8d02202f94a8928c543d91be6fc709141ce7760b5f33bfd5fdab4a3ccee4b3ca1791"
            hex"80308201383081e0a003020102020101300a06082a8648ce3d040302301c311a301806035504030c1141726b68652053"
            hex"475820526f6f74204341301e170d3236303130313030303030305a170d3335303130313030303030305a301c311a3018"
            hex"06035504030c1141726b68652053475820526f6f742043413059301306072a8648ce3d020106082a8648ce3d03010703"
            hex"4200047a9837b9a369f2b7d72bed3f74a53a5168ad04c4b8629fed77ab076a623e00bbe1b08674a0353dcf830cb2368c"
            hex"d6702bb9ef715b854eff592bc3952d811666cfa3133011300f0603551d130101ff040530030101ff300a06082a8648ce"
            hex"3d040302034700304402207952f97ec5b28578fc8a2be46748ab531b50d42fd02f0973c915886a4e8958cb022051344c"
            hex"c7e94205711131d4bf3a7ac11d770a3c5a26b60f09c71ab51bccc25f6a";
    }

    function _verifier() internal view virtual returns (IDcapQuoteVerifier);
    function _invalidateCollateralOrState() internal virtual;

    /// @notice Hash canônico de 48 bytes esperado para `MRTD` em citações TDX v4 (`keccak256(mrTd48)`).
    function _expectedTdxMrEnclave() internal pure virtual returns (bytes32) {
        return GOLDEN_TDX_MR_ENCLAVE;
    }

    /// @notice Hash canônico de 48 bytes esperado para `MRSIGNERSEAM` em citações TDX v4 (`keccak256(mrSignerSeam48)`).
    function _expectedTdxMrSigner() internal pure virtual returns (bytes32) {
        return GOLDEN_TDX_MR_SIGNER;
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

    /// @notice Valida o provisionamento via `DeployStage3.deployAutomataDcapAdapter` (modo on-chain com RIP-7212
    ///         e fallback automático para modo ZK-DCAP sem RIP-7212) e confirma o isolamento dos mocks em `test/mocks/`.
    function test_deploy_stage3_automata_dcap_and_mock_isolation() public {
        assertTrue(automataMock.IS_TEST_MOCK(), "MockAutomataDcapAttestation deve declarar IS_TEST_MOCK");
        MockDcapQuoteVerifier dcapMock = new MockDcapQuoteVerifier(true, TCB_UP_TO_DATE);
        assertTrue(dcapMock.IS_TEST_MOCK(), "MockDcapQuoteVerifier deve declarar IS_TEST_MOCK");

        DeployStage3 deployScript = new DeployStage3();
        address pccsRouterAddr = address(0x50CC);
        MockAutomataDcapAttestation zkMock = new MockAutomataDcapAttestation();

        // 1. Rede com RIP-7212 disponível usa Automata on-chain diretamente.
        (AutomataDcapQuoteAdapter onchainAdapter, bool usedFallbackOnchain) = deployScript.deployAutomataDcapAdapter(
            DeployStage3.AutomataDcapDeployConfig({
                governance: address(this),
                automataAttestation: address(automataMock),
                zkDcapAttestation: address(0),
                pccsRouter: pccsRouterAddr,
                verifyGasCap: 5_000_000,
                rip7212Available: true,
                wavsTeeVerifier: address(0)
            })
        );
        assertFalse(usedFallbackOnchain);
        assertFalse(onchainAdapter.zkDcapMode());
        assertEq(onchainAdapter.automataAttestation(), address(automataMock));
        assertEq(onchainAdapter.pccsRouter(), pccsRouterAddr);

        // 2. Rede AGIEVM customizada sem RIP-7212 e teto de gas acima do limiar falha fechado sem zkDcapAttestation.
        vm.expectRevert(DeployStage3.MissingZkDcapFallbackAddress.selector);
        deployScript.deployAutomataDcapAdapter(
            DeployStage3.AutomataDcapDeployConfig({
                governance: address(this),
                automataAttestation: address(automataMock),
                zkDcapAttestation: address(0),
                pccsRouter: pccsRouterAddr,
                verifyGasCap: 5_000_000,
                rip7212Available: false,
                wavsTeeVerifier: address(0)
            })
        );

        // 3. Rede AGIEVM customizada sem RIP-7212 com zkDcapAttestation configurado ativa modo ZK-DCAP.
        (AutomataDcapQuoteAdapter zkAdapter, bool usedFallbackZk) = deployScript.deployAutomataDcapAdapter(
            DeployStage3.AutomataDcapDeployConfig({
                governance: address(this),
                automataAttestation: address(automataMock),
                zkDcapAttestation: address(zkMock),
                pccsRouter: pccsRouterAddr,
                verifyGasCap: 5_000_000,
                rip7212Available: false,
                wavsTeeVerifier: address(0)
            })
        );
        assertTrue(usedFallbackZk);
        assertTrue(zkAdapter.zkDcapMode());
        assertEq(zkAdapter.automataAttestation(), address(zkMock));
    }
}

/// @notice Stub local de `IAutomataDcapAttestation` para vetores dourados Intel SGX/TDX no contrato de teste.
contract StubAutomataDcapAttestation is IAutomataDcapAttestation {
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

/// @title AutomataDcapQuoteAdapterStubContractTest
/// @notice Suíte parametrizada de contrato `IDcapQuoteVerifier` validando invariantes fail-closed
///         sobre `MockDcapQuoteVerifier` e o contrato canônico `AutomataDcapQuoteAdapter` com vetores dourados SGX/TDX.
contract AutomataDcapQuoteAdapterStubContractTest is Test {
    bytes32 internal constant REPORT_DATA_HEAD = keccak256("arkhe-dcap-report-data-head-v1");
    bytes32 internal constant SGX_MR_ENCLAVE = keccak256("arkhe-sgx-mrenclave-v1");
    bytes32 internal constant SGX_MR_SIGNER = keccak256("arkhe-sgx-mrsigner-v1");
    bytes32 internal constant TCB_UP_TO_DATE = keccak256("UpToDate");
    bytes32 internal constant TCB_SW_HARDENING = keccak256("SWHardeningNeeded");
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
        // teeType = 0x81000000 (TDX canônico)
        output[2] = 0x81;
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
        vm.expectRevert(AutomataDcapQuoteAdapter.ZeroAddress.selector);
        new AutomataDcapQuoteAdapter(address(this), address(0), address(0), 0, false);

        vm.expectRevert(AutomataDcapQuoteAdapter.ZeroAddress.selector);
        new AutomataDcapQuoteAdapter(address(0), address(0x1234), address(0), 0, false);
    }

    function test_automata_adapter_sgx_v3_and_v4_golden_vectors_and_1bit_mutations() public {
        bytes memory sgxV3Output = _buildSgxVerifiedOutput(3, 0, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        StubAutomataDcapAttestation automata = new StubAutomataDcapAttestation(true, sgxV3Output);
        AutomataDcapQuoteAdapter adapter =
            new AutomataDcapQuoteAdapter(address(this), address(automata), address(0), 0, false);

        _assertRejectsEmptyQuote(adapter);
        _assertRejectsZeroExpectedFields(adapter, SAMPLE_QUOTE);
        _assertAcceptsValidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER, TCB_UP_TO_DATE);
        _assertRejects1BitMutations(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        // SGX V4 com SWHardeningNeeded (status 1) e Revoked (status 6).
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
        StubAutomataDcapAttestation automata = new StubAutomataDcapAttestation(true, tdxOutput);
        AutomataDcapQuoteAdapter adapter =
            new AutomataDcapQuoteAdapter(address(this), address(automata), address(0), 0, false);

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

    /// @notice Regressão: garante rejeição fail-closed de enclave/TD com `DEBUG == 1`,
    ///         rejeição de `TEE_TYPE_TDX` legado (`0x00000081`) e aceitação do TDX canônico
    ///         (`TEE_TYPE_TDX = 0x81000000`) com status `"SWHardeningNeeded"`.
    function test_rejects_debug_enclave_and_accepts_canonical_tdx() public {
        // 1. Enclave SGX com `DEBUG == 1` (offset 13 + 48 = 61, bit 1 = 0x02) deve ser rejeitado.
        bytes memory sgxDebugOutput = _buildSgxVerifiedOutput(3, 0, SGX_MR_ENCLAVE, SGX_MR_SIGNER, REPORT_DATA_HEAD);
        sgxDebugOutput[13 + 48] = bytes1(uint8(sgxDebugOutput[13 + 48]) | 0x02);
        StubAutomataDcapAttestation automata = new StubAutomataDcapAttestation(true, sgxDebugOutput);
        AutomataDcapQuoteAdapter adapter =
            new AutomataDcapQuoteAdapter(address(this), address(automata), address(0), 0, false);

        _assertRejectsInvalidQuote(adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, SGX_MR_ENCLAVE, SGX_MR_SIGNER);

        // 2. TD TDX v4 canônico (`TEE_TYPE_TDX = 0x81000000`) com `"SWHardeningNeeded"` deve ser aceito.
        bytes memory mrTd48 =
            abi.encodePacked(keccak256("tdx-canonical-mrtd-hi"), bytes16(keccak256("tdx-canonical-mrtd-lo")));
        bytes memory mrSignerSeam48 = abi.encodePacked(
            keccak256("tdx-canonical-mrsignerseam-hi"), bytes16(keccak256("tdx-canonical-mrsignerseam-lo"))
        );
        bytes32 expectedMrTdDigest = keccak256(mrTd48);
        bytes32 expectedMrSignerSeamDigest = keccak256(mrSignerSeam48);

        bytes memory canonicalTdxSwOutput = _buildTdxVerifiedOutput(1, mrTd48, mrSignerSeam48, REPORT_DATA_HEAD);
        assertEq(adapter.TEE_TYPE_TDX(), bytes4(0x81000000));
        automata.setResponse(true, canonicalTdxSwOutput, false);
        _assertAcceptsValidQuote(
            adapter,
            SAMPLE_QUOTE,
            REPORT_DATA_HEAD,
            expectedMrTdDigest,
            expectedMrSignerSeamDigest,
            keccak256("SWHardeningNeeded")
        );

        // 3. TD TDX v4 com `DEBUG == 1` (offset 13 + 120 = 133, bit 0 = 0x01) deve ser rejeitado.
        bytes memory tdxDebugOutput = _buildTdxVerifiedOutput(1, mrTd48, mrSignerSeam48, REPORT_DATA_HEAD);
        tdxDebugOutput[13 + 120] = bytes1(uint8(tdxDebugOutput[13 + 120]) | 0x01);
        automata.setResponse(true, tdxDebugOutput, false);
        _assertRejectsInvalidQuote(
            adapter, SAMPLE_QUOTE, REPORT_DATA_HEAD, expectedMrTdDigest, expectedMrSignerSeamDigest
        );

        // 4. TD TDX v4 com `teeType` legado incorreto (`0x00000081`) deve ser rejeitado.
        bytes memory legacyTdxOutput = _buildTdxVerifiedOutput(1, mrTd48, mrSignerSeam48, REPORT_DATA_HEAD);
        legacyTdxOutput[2] = 0x00;
        legacyTdxOutput[5] = 0x81;
        automata.setResponse(true, legacyTdxOutput, false);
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
