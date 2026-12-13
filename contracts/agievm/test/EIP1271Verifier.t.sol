// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {EIP1271Verifier} from "../src/EIP1271Verifier.sol";
import {IERC1271} from "../src/IERC1271.sol";
import {ReasonCodes} from "../src/ReasonCodes.sol";

/// @notice Carteira EIP-1271 válida para testes unitários.
contract MockValidEIP1271Wallet is IERC1271 {
    bytes32 public immutable expectedSigHash;

    constructor(bytes memory expectedSig) {
        expectedSigHash = keccak256(expectedSig);
    }

    function isValidSignature(bytes32, bytes memory signature) external view override returns (bytes4) {
        if (keccak256(signature) == expectedSigHash) {
            return IERC1271.isValidSignature.selector;
        }
        return 0xffffffff;
    }
}

/// @notice Carteira EIP-1271 que retorna valor mágico inválido.
contract MockWrongMagicWallet is IERC1271 {
    function isValidSignature(bytes32, bytes memory) external pure override returns (bytes4) {
        return bytes4(0xdeadbeef);
    }
}

/// @notice Carteira EIP-1271 que reverte incondicionalmente.
contract MockRevertingWallet is IERC1271 {
    error WalletRejected();

    function isValidSignature(bytes32, bytes memory) external pure override returns (bytes4) {
        revert WalletRejected();
    }
}

/// @notice Carteira maliciosa que tenta mutar estado dentro de isValidSignature (bloqueada por staticcall).
contract MockStateMutatingWallet {
    uint256 public counter;

    function isValidSignature(bytes32, bytes memory) external returns (bytes4) {
        counter += 1;
        return IERC1271.isValidSignature.selector;
    }
}

/// @notice Carteira maliciosa que tenta consumir todo o gás fornecido (bloqueada pelo teto de gás).
contract MockGasGriefWallet is IERC1271 {
    function isValidSignature(bytes32, bytes memory) external pure override returns (bytes4) {
        uint256 acc = 1;
        while (true) {
            acc = uint256(keccak256(abi.encode(acc)));
        }
        return IERC1271.isValidSignature.selector;
    }
}

/// @notice Carteira maliciosa que retorna um bloco gigante de dados (return-bomb).
contract MockReturnBombWallet {
    function isValidSignature(bytes32, bytes memory) external pure {
        assembly {
            // Retorna 4096 bytes começando com o valor mágico para testar rejeição de tamanho inválido.
            mstore(0x00, shl(224, 0x1626ba7e))
            return(0x00, 4096)
        }
    }
}

contract EIP1271VerifierTest {
    bytes32 private constant TEST_HASH = keccak256("agievm-stage3-eip1271-digest");
    bytes private constant VALID_SIG = bytes("assinatura-multisig-valida");

    EIP1271Verifier private verifier;

    function setUp() public {
        verifier = new EIP1271Verifier(0);
    }

    function test_valid_eip1271_magic_value_accepts() public {
        MockValidEIP1271Wallet wallet = new MockValidEIP1271Wallet(VALID_SIG);
        (bool valid, bytes32 reason) = verifier.verify(
            TEST_HASH, VALID_SIG, abi.encodePacked(address(wallet)), ReasonCodes.SCHEME_EIP1271
        );
        assert(valid);
        assert(reason == ReasonCodes.APPROVED);
    }

    function test_wrong_signature_and_wrong_magic_value_reject() public {
        MockValidEIP1271Wallet validWallet = new MockValidEIP1271Wallet(VALID_SIG);
        (bool validWrongSig, bytes32 reasonWrongSig) = verifier.verify(
            TEST_HASH,
            bytes("assinatura-errada"),
            abi.encodePacked(address(validWallet)),
            ReasonCodes.SCHEME_EIP1271
        );
        assert(!validWrongSig);
        assert(reasonWrongSig == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        MockWrongMagicWallet wrongMagicWallet = new MockWrongMagicWallet();
        (bool validWrongMagic, bytes32 reasonWrongMagic) = verifier.verify(
            TEST_HASH,
            VALID_SIG,
            abi.encodePacked(address(wrongMagicWallet)),
            ReasonCodes.SCHEME_EIP1271
        );
        assert(!validWrongMagic);
        assert(reasonWrongMagic == ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function test_reverting_wallet_rejects_without_reverting_caller() public {
        MockRevertingWallet wallet = new MockRevertingWallet();
        (bool valid, bytes32 reason) = verifier.verify(
            TEST_HASH, VALID_SIG, abi.encodePacked(address(wallet)), ReasonCodes.SCHEME_EIP1271
        );
        assert(!valid);
        assert(reason == ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function test_state_mutating_wallet_rejects_and_leaves_state_unchanged() public {
        MockStateMutatingWallet wallet = new MockStateMutatingWallet();
        (bool valid, bytes32 reason) = verifier.verify(
            TEST_HASH, VALID_SIG, abi.encodePacked(address(wallet)), ReasonCodes.SCHEME_EIP1271
        );
        assert(!valid);
        assert(reason == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        assert(wallet.counter() == 0);
    }

    function test_gas_griefing_wallet_rejects_within_gas_cap() public {
        EIP1271Verifier tightVerifier = new EIP1271Verifier(30_000);
        MockGasGriefWallet wallet = new MockGasGriefWallet();

        uint256 gasBefore = gasleft();
        (bool valid, bytes32 reason) = tightVerifier.verify(
            TEST_HASH, VALID_SIG, abi.encodePacked(address(wallet)), ReasonCodes.SCHEME_EIP1271
        );
        uint256 gasSpent = gasBefore - gasleft();

        assert(!valid);
        assert(reason == ReasonCodes.REJECTED_INVALID_SIGNATURE);
        // Garante que o teto impediu o esgotamento de gás do chamador.
        assert(gasSpent < 80_000);
    }

    function test_return_bomb_wallet_rejects_safely() public {
        MockReturnBombWallet wallet = new MockReturnBombWallet();
        (bool valid, bytes32 reason) = verifier.verify(
            TEST_HASH, VALID_SIG, abi.encodePacked(address(wallet)), ReasonCodes.SCHEME_EIP1271
        );
        assert(!valid);
        assert(reason == ReasonCodes.REJECTED_INVALID_SIGNATURE);
    }

    function test_eoa_zero_address_invalid_length_and_wrong_scheme_reject() public view {
        // EOA sem código
        (bool vEoa, bytes32 rEoa) = verifier.verify(
            TEST_HASH, VALID_SIG, abi.encodePacked(address(0x1234)), ReasonCodes.SCHEME_EIP1271
        );
        assert(!vEoa && rEoa == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Tamanho de pubkey inválido
        (bool vLen, bytes32 rLen) = verifier.verify(
            TEST_HASH, VALID_SIG, hex"1234", ReasonCodes.SCHEME_EIP1271
        );
        assert(!vLen && rLen == ReasonCodes.REJECTED_INVALID_SIGNATURE);

        // Esquema incorreto
        (bool vScheme, bytes32 rScheme) = verifier.verify(
            TEST_HASH,
            VALID_SIG,
            abi.encodePacked(address(0x1234)),
            ReasonCodes.SCHEME_ECDSA_SECP256K1
        );
        assert(!vScheme && rScheme == ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
    }
}
