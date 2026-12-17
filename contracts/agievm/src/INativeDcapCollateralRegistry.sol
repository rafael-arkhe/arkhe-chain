// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

/// @title INativeDcapCollateralRegistry
/// @notice Interface de governança para colateral Intel SGX/TDX DCAP usado pelo verificador nativo P-256.
/// @dev Permite fixar chaves públicas Intel Root CA (secp256r1), revogações de chaves PCK e
///      mapeamentos FMSPC -> status TCB com prazos estritos de expiração.
interface INativeDcapCollateralRegistry {
    /// @notice Registro de chave pública Intel Root CA (NIST P-256) fixada sob governança.
    struct RootCaKey {
        bytes32 qx;
        bytes32 qy;
        uint64 expiresAt;
        bool active;
    }

    /// @notice Registro de status TCB para um identificador FMSPC de 6 bytes.
    struct TcbRecord {
        bytes32 tcbStatusHash;
        uint64 expiresAt;
        bool active;
    }

    /// @notice Registro de revogação de chave pública de certificado PCK Leaf.
    struct RevocationRecord {
        uint64 revokedAt;
        uint64 expiresAt;
        bool revoked;
    }

    /// @notice Política de identidade do Quoting Enclave (QE Report) fixada sob governança por tipo de TEE.
    struct QeIdentityPolicy {
        bytes32 mrsigner;
        uint16 isvprodid;
        uint16 minIsvsvn;
        uint64 expiresAt;
        bool active;
    }

    error Unauthorized();
    error ZeroAddress();
    error InvalidPublicKey();
    error InvalidExpiry();
    error InvalidTcbStatus();
    error InvalidFmspc();
    error InvalidTeeType();
    error InvalidQeIdentity();

    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event P256VerifiersUpdated(address indexed p256Verifier, address indexed stylusVerifier);
    event RootCaKeyPinned(bytes32 indexed keyId, bytes32 qx, bytes32 qy, uint64 expiresAt, bool active);
    event PckRevocationUpdated(bytes32 indexed pckKeyHash, bool revoked, uint64 expiresAt);
    event FmspcTcbStatusUpdated(bytes6 indexed fmspc, bytes32 indexed tcbStatusHash, uint64 expiresAt, bool active);
    event QeIdentityPolicyUpdated(
        uint32 indexed teeType,
        bytes32 indexed mrsigner,
        uint16 isvprodid,
        uint16 minIsvsvn,
        uint64 expiresAt,
        bool active
    );

    /// @notice Endereço de governança autorizado a atualizar colateral DCAP e verificadores P-256.
    function governance() external view returns (address);

    /// @notice Endereço do contrato `P256Verifier` (RIP-7212 + fallback em Solidity puro).
    function p256Verifier() external view returns (address);

    /// @notice Endereço opcional do coprocessador Arbitrum Stylus `IP256StylusVerifier`.
    function stylusP256Verifier() external view returns (address);

    /// @notice Transfere a governança do registro de colateral DCAP.
    function setGovernance(address newGovernance) external;

    /// @notice Configura o verificador P-256 padrão e o coprocessador Stylus P-256 opcional.
    function setP256Verifiers(address p256Verifier_, address stylusVerifier_) external;

    /// @notice Fixa ou revoga uma chave pública Intel Root CA (qx, qy) com prazo estrito de expiração.
    function pinRootCaKey(bytes32 qx, bytes32 qy, uint64 expiresAt, bool active) external;

    /// @notice Indica se a chave pública Intel Root CA (qx, qy) está ativa e dentro do prazo de validade.
    function isRootCaKeyValid(bytes32 qx, bytes32 qy) external view returns (bool);

    /// @notice Marca ou limpa a revogação de uma chave PCK (`keccak256(abi.encodePacked(pckQx, pckQy))`).
    function setPckRevocation(bytes32 pckKeyHash, bool revoked, uint64 expiresAt) external;

    /// @notice Indica se uma chave pública PCK está revogada no instante atual.
    function isPckRevoked(bytes32 pckKeyHash) external view returns (bool);

    /// @notice Define o resumo de status TCB permitido para um FMSPC de 6 bytes com expiração estrita.
    function setFmspcTcbStatus(bytes6 fmspc, bytes32 tcbStatusHash, uint64 expiresAt, bool active) external;

    /// @notice Consulta o status TCB vigente para um FMSPC de 6 bytes.
    function getFmspcTcbStatus(bytes6 fmspc) external view returns (bool valid, bytes32 tcbStatusHash, uint64 expiresAt);

    /// @notice Define a política de identidade do QE Report sob governança para um tipo de TEE (`0x0` SGX ou `0x81` TDX).
    function setQeIdentityPolicy(
        uint32 teeType,
        bytes32 mrsigner,
        uint16 isvprodid,
        uint16 minIsvsvn,
        uint64 expiresAt,
        bool active
    ) external;

    /// @notice Consulta a política de identidade do QE Report vigente para um tipo de TEE.
    function getQeIdentityPolicy(uint32 teeType)
        external
        view
        returns (bool valid, bytes32 mrsigner, uint16 isvprodid, uint16 minIsvsvn, uint64 expiresAt);
}
