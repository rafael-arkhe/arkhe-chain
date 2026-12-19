// SPDX-License-Identifier: Apache-2.0
pragma solidity >=0.8.20 <0.9.0;

import {IProofSchemeVerifier} from "./IProofSchemeVerifier.sol";

/// @title IWinterfellStarkVerifier
/// @notice Interface mínima de verificação externa compatível com `IProofSchemeVerifier` para o
///         verificador Winterfell (Arbitrum Stylus / WASM ou ponte de atestação cross-chain)
///         que reutiliza `winter-verifier-0.13` e impõe o piso mínimo de `minSecurityBits() >= 96`
///         (`num_queries = 32`, `blowup_factor = 16`, `grinding_factor = 12`), em paridade com
///         `contracts/cosmwasm/proof-scheme-router/src/verifiers.rs`.
///         O esquema `FN-DSA` permanece explicitamente adiado.
interface IWinterfellStarkVerifier is IProofSchemeVerifier {
    /// @notice Retorna o piso mínimo de bits de segurança conjecturados imposto pelo verificador Winterfell.
    function minSecurityBits() external view returns (uint32);

    /// @notice Retorna o identificador de imagem AIR fixado no verificador externo.
    function pinnedImageId() external view returns (bytes32);
}

/// @title IWinterfellAttestationBridgeVerifier
/// @notice Extensão de `IWinterfellStarkVerifier` para verificação de compromissos `bytes32`
///         atestados por quórum cross-chain (Juno/CosmWasm `proof-scheme-router` executando
///         `winter-verifier-0.13`) sob domínio tipado EIP-712 com TTL fail-closed.
///         O suporte a `FN-DSA` permanece explicitamente adiado.
interface IWinterfellAttestationBridgeVerifier is IWinterfellStarkVerifier {
    /// @notice Payload de atestação cross-chain codificado via ABI após o cabeçalho canônico
    ///         Winterfell de 48 bytes (`imageId (32B) || finalState (16B)`).
    struct WinterfellBridgeAttestation {
        /// @notice Compromisso `bytes32` canônico vinculando `proofSchemeId`, `pinnedImageId`,
        ///         `minSecurityBits`, `finalState`, `keccak256(abi.encode(publicInputs))` e `sourceProofHash`.
        bytes32 commitment;
        /// @notice Resumo `keccak256` dos bytes da prova Winterfell verificada na cadeia de origem.
        bytes32 sourceProofHash;
        /// @notice Timestamp Unix (segundos) em que o quórum cross-chain emitiu a atestação.
        uint64 attestedAt;
        /// @notice Timestamp Unix (segundos) de expiração da atestação (fail-closed quando vencido).
        uint64 expiresAt;
        /// @notice Identificador canônico da cadeia/roteador de origem (ex.: Juno/CosmWasm).
        bytes32 sourceChainId;
        /// @notice Assinaturas ECDSA secp256k1 (65 bytes `r || s || v` cada, low-`s` estrito)
        ///         emitidas por atestadores distintos do quórum sobre o digest EIP-712.
        bytes[] signatures;
    }

    /// @notice Indica explicitamente que o esquema pós-quântico `FN-DSA` está adiado.
    function FN_DSA_DEFERRED() external view returns (bool);

    /// @notice Retorna o separador de domínio EIP-712 vinculado a `block.chainid` e `address(this)`.
    function domainSeparator() external view returns (bytes32);

    /// @notice Retorna o identificador da cadeia/domínio de origem fixado no verificador de ponte.
    function sourceChainId() external view returns (bytes32);

    /// @notice Retorna o limiar mínimo de assinaturas distintas exigido do quórum de atestação.
    function quorumThreshold() external view returns (uint256);

    /// @notice Retorna o TTL máximo (em segundos) aceito para atestações cross-chain.
    function maxAttestationTtlSecs() external view returns (uint64);

    /// @notice Indica se `account` pertence ao conjunto ativo de atestadores autorizados do quórum.
    function isAttestor(address account) external view returns (bool);

    /// @notice Calcula o compromisso `bytes32` canônico que vincula `proofSchemeId`,
    ///         `pinnedImageId`, `minSecurityBits`, `finalState`, `keccak256(abi.encode(publicInputs))`
    ///         e `sourceProofHash`.
    function computeProofCommitment(
        bytes32 proofSchemeId,
        bytes16 finalState,
        bytes32[] calldata publicInputs,
        bytes32 sourceProofHash
    ) external view returns (bytes32);

    /// @notice Calcula o digest EIP-712 (`\x19\x01 || domainSeparator() || structHash`)
    ///         assinado pelo quórum cross-chain para um compromisso e janela TTL.
    function computeAttestationDigest(bytes32 commitment, bytes32 sourceChainId_, uint64 attestedAt, uint64 expiresAt)
        external
        view
        returns (bytes32);
}
