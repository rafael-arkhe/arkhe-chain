// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {IERC1271} from "./IERC1271.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ReasonCodes} from "./ReasonCodes.sol";

/// @title EIP1271Verifier
/// @notice Verificador EIP-1271 (Stage 3) para carteiras de contrato inteligente (multisig e ERC-4337).
/// @dev Executa staticcall com teto de gás e cópia limitada a 32 bytes para evitar griefing e return-bombing.
contract EIP1271Verifier is ISignatureVerifier {
    error InvalidGasCap();

    /// @notice Valor mágico canônico EIP-1271: bytes4(keccak256("isValidSignature(bytes32,bytes)")).
    bytes4 public constant EIP1271_MAGIC_VALUE = IERC1271.isValidSignature.selector;

    /// @notice Teto padrão de gás para o staticcall na carteira de contrato inteligente.
    uint256 public constant DEFAULT_MAX_STATICCALL_GAS = 100_000;

    /// @notice Teto máximo de gás permitido por chamada staticcall EIP-1271.
    uint256 public immutable maxStaticcallGas;

    constructor(uint256 maxStaticcallGas_) {
        if (maxStaticcallGas_ == 0) {
            maxStaticcallGas = DEFAULT_MAX_STATICCALL_GAS;
        } else {
            if (maxStaticcallGas_ < 5_000) revert InvalidGasCap();
            maxStaticcallGas = maxStaticcallGas_;
        }
    }

    /// @inheritdoc ISignatureVerifier
    function verify(
        bytes32 messageHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external view override returns (bool valid, bytes32 reasonCode) {
        if (signatureScheme != ReasonCodes.SCHEME_EIP1271) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        if (pubkey.length != 20) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // Conversão segura para bytes20 porque pubkey.length == 20 foi validado acima.
        // forge-lint: disable-next-line(unsafe-typecast)
        address wallet = address(bytes20(pubkey));
        if (wallet == address(0) || wallet.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        bytes memory callData = abi.encodeWithSelector(EIP1271_MAGIC_VALUE, messageHash, signature);
        uint256 gasCap = maxStaticcallGas;
        bool success;
        uint256 returnSize;
        bytes32 returnedWord = bytes32(0);

        // staticcall com teto de gás e janela de saída fixa em 32 bytes impede mutação de estado e return-bombing.
        assembly {
            success := staticcall(gasCap, wallet, add(callData, 0x20), mload(callData), 0x00, 0x20)
            returnSize := returndatasize()
            if iszero(lt(returnSize, 0x20)) {
                returnedWord := mload(0x00)
            }
        }

        if (!success || returnSize != 32 || returnedWord != bytes32(EIP1271_MAGIC_VALUE)) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        return (true, ReasonCodes.APPROVED);
    }
}
