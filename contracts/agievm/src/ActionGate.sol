// SPDX-License-Identifier: Apache-2.0
pragma solidity 0.8.28;

import {AegisPolicyRegistry} from "./AegisPolicyRegistry.sol";
import {IChatModel} from "./IChatModel.sol";
import {IERC1271} from "./IERC1271.sol";
import {IP256StylusVerifier} from "./IP256StylusVerifier.sol";
import {ISafetyPlane} from "./ISafetyPlane.sol";
import {ISignatureVerifier} from "./ISignatureVerifier.sol";
import {ModelRegistry} from "./ModelRegistry.sol";
import {PinnedSkillRegistry} from "./PinnedSkillRegistry.sol";
import {ReasonCodes} from "./ReasonCodes.sol";
import {WormGraphReceiptAnchor} from "./WormGraphReceiptAnchor.sol";

interface IPolicyRegistryProvider {
    function policyRegistry() external view returns (AegisPolicyRegistry);
}

/// @title ActionGate
/// @notice Portão de execução on-chain do AGIEVM.
/// @dev Delega verificação criptográfica a ISignatureVerifier e impõe a ordem estrita M1:
///      ISafetyPlane.evaluateAction -> Verificador (ECDSA / EIP-1271 inline / P-256 Stylus ou RIP-7212)
///      -> nonce monotônico -> ModelRegistry.resolve(modelId) -> IChatModel.chat(bytes).
contract ActionGate {
    error ZeroAddress();
    error Unauthorized();
    error InvalidScheme();
    error ReceiptAnchorAlreadySet();
    error UnauthorizedHeartbeatRelayer();
    error NonMonotonicHeartbeatHeight(uint64 providedHeight, uint64 lastHeight);
    error NonMonotonicHeartbeatTimestamp(uint64 providedTimestamp, uint64 lastTimestamp);
    error HeartbeatTimestampTooFarInFuture(uint64 providedTimestamp, uint256 maxAllowedTimestamp);
    error InvalidHeartbeatProofHash();

    enum ActionType {
        CHAT,
        TOOL_CALL
    }

    struct GateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
    }

    struct TypedActionRequest {
        bytes32 proposalHash;
        bytes32 modelId;
        uint256 nonce;
        bytes prompt;
        bytes signature;
        bytes pubkey;
        bytes32 signatureScheme;
        ActionType actionType;
        string dappName;
        bytes32 skillHash;
    }

    struct TypedGateResult {
        bool approved;
        bytes32 reasonCode;
        bytes32 receiptHash;
        bytes32 chatSeed;
        bytes32 replyHash;
        bytes reply;
        bytes32 skillHash;
    }

    event ReceiptAnchorBound(address indexed receiptAnchor);
    event GovernanceUpdated(address indexed previousGovernance, address indexed newGovernance);
    event PinnedSkillRegistryUpdated(
        address indexed previousRegistry, address indexed newRegistry
    );
    event PolicyRegistryUpdated(address indexed previousRegistry, address indexed newRegistry);

    event ReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    event ActionReceiptAnchored(
        bytes32 indexed receiptHash,
        bytes32 indexed proposalHash,
        bytes32 indexed modelId,
        ActionType actionType,
        string dappName,
        bytes32 skillHash,
        bytes32 chatSeed,
        bytes32 replyHash,
        bytes32 gateVersion,
        bytes32 policyId,
        bytes32 signatureScheme
    );

    event VerifierRegistered(bytes32 indexed signatureScheme, address indexed verifier);
    event P256StylusVerifierUpdated(address indexed previousVerifier, address indexed newVerifier);
    event Rip7212EnabledUpdated(bool enabled);
    event HeartbeatConfigUpdated(bool enforced, uint64 ttlSeconds);
    event HeartbeatRelayerUpdated(address indexed previousRelayer, address indexed newRelayer);
    event HeartbeatRecorded(
        uint64 indexed junoHeight,
        uint64 junoTimestamp,
        bytes32 indexed proofHash,
        address indexed relayer
    );

    bytes4 internal constant EIP1271_MAGIC_VALUE = 0x1626ba7e;
    uint256 internal constant EIP1271_GAS_CAP = 100_000;
    uint256 internal constant P256_STYLUS_GAS_CAP = 250_000;
    address internal constant RIP7212_PRECOMPILE = address(0x0100);
    uint64 public constant MAX_HEARTBEAT_FUTURE_SKEW_SECONDS = 30;

    // Parâmetros canônicos da curva NIST P-256 (secp256r1) para defesa em profundidade.
    uint256 internal constant P256_P =
        0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant P256_N =
        0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant P256_HALF_N =
        0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8;

    address public immutable deployer;
    address public governance;
    ISafetyPlane public immutable safetyPlane;
    ISignatureVerifier public immutable signatureVerifier;
    ModelRegistry public immutable modelRegistry;
    bytes32 public immutable gateVersion;
    bytes32 public immutable policyId;
    WormGraphReceiptAnchor public receiptAnchor;
    PinnedSkillRegistry public pinnedSkillRegistry;
    AegisPolicyRegistry public policyRegistry;

    mapping(bytes32 => address) public verifiers;
    address public p256StylusVerifier;
    bool public rip7212Enabled;

    // Supervisão de vivacidade Juno x/clock v2 (ADR-020).
    bool public heartbeatEnforced;
    uint64 public heartbeatTtlSeconds;
    uint64 public lastHeartbeatTimestamp;
    uint64 public lastHeartbeatBlockHeight;
    bytes32 public lastHeartbeatProofHash;
    address public heartbeatRelayer;

    mapping(bytes32 => uint256) public lastNonce;

    constructor(
        ISafetyPlane safetyPlane_,
        ISignatureVerifier signatureVerifier_,
        ModelRegistry modelRegistry_,
        bytes32 gateVersion_,
        bytes32 policyId_
    ) {
        if (
            address(safetyPlane_) == address(0) || address(signatureVerifier_) == address(0)
                || address(modelRegistry_) == address(0)
        ) {
            revert ZeroAddress();
        }
        deployer = msg.sender;
        governance = msg.sender;
        safetyPlane = safetyPlane_;
        signatureVerifier = signatureVerifier_;
        modelRegistry = modelRegistry_;
        gateVersion = gateVersion_;
        policyId = policyId_;

        emit GovernanceUpdated(address(0), msg.sender);
        verifiers[ReasonCodes.SCHEME_ECDSA_SECP256K1] = address(signatureVerifier_);
        emit VerifierRegistered(ReasonCodes.SCHEME_ECDSA_SECP256K1, address(signatureVerifier_));
    }

    modifier onlyDeployer() {
        if (msg.sender != deployer) revert Unauthorized();
        _;
    }

    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    /// @notice Transfere o endereço de governança autorizado a vincular `PinnedSkillRegistry`.
    function setGovernance(address newGovernance) external onlyGovernance {
        if (newGovernance == address(0)) revert ZeroAddress();
        address previous = governance;
        governance = newGovernance;
        emit GovernanceUpdated(previous, newGovernance);
    }

    /// @notice Registra ou atualiza um verificador compatível com ISignatureVerifier na tabela de despacho.
    function setVerifier(bytes32 signatureScheme, address verifier) external onlyDeployer {
        if (signatureScheme == bytes32(0)) revert InvalidScheme();
        verifiers[signatureScheme] = verifier;
        emit VerifierRegistered(signatureScheme, verifier);
    }

    /// @notice Configura o endereço do contrato Arbitrum Stylus P256StylusVerifier.
    function setP256StylusVerifier(address verifier) external onlyDeployer {
        if (verifier == address(0)) revert ZeroAddress();
        address previous = p256StylusVerifier;
        p256StylusVerifier = verifier;
        emit P256StylusVerifierUpdated(previous, verifier);
    }

    /// @notice Ativa ou desativa o caminho rápido RIP-7212 (pré-compilado 0x0100) para P-256.
    function setRip7212Enabled(bool enabled) external onlyDeployer {
        rip7212Enabled = enabled;
        emit Rip7212EnabledUpdated(enabled);
    }

    /// @notice Vincula o contrato `WormGraphReceiptAnchor` uma única vez; restrito ao deployer.
    function setReceiptAnchor(WormGraphReceiptAnchor receiptAnchor_) external {
        if (msg.sender != deployer) revert Unauthorized();
        if (address(receiptAnchor_) == address(0)) revert ZeroAddress();
        if (address(receiptAnchor) != address(0)) revert ReceiptAnchorAlreadySet();

        receiptAnchor = receiptAnchor_;
        emit ReceiptAnchorBound(address(receiptAnchor_));
    }

    /// @notice Configura o contrato `PinnedSkillRegistry` usado para verificação fail-closed de skills; restrito à governança.
    function setPinnedSkillRegistry(PinnedSkillRegistry pinnedSkillRegistry_)
        external
        onlyGovernance
    {
        if (address(pinnedSkillRegistry_) == address(0)) revert ZeroAddress();
        address previous = address(pinnedSkillRegistry);
        pinnedSkillRegistry = pinnedSkillRegistry_;
        emit PinnedSkillRegistryUpdated(previous, address(pinnedSkillRegistry_));
    }

    /// @notice Configura explicitamente o contrato `AegisPolicyRegistry` para verificação fail-closed de skills.
    function setPolicyRegistry(AegisPolicyRegistry policyRegistry_) external onlyDeployer {
        if (address(policyRegistry_) == address(0)) revert ZeroAddress();
        address previous = address(policyRegistry);
        policyRegistry = policyRegistry_;
        emit PolicyRegistryUpdated(previous, address(policyRegistry_));
    }

    /// @notice Resolve o `AegisPolicyRegistry` vinculado diretamente ou exposto por `safetyPlane`.
    function resolvePolicyRegistry() public view returns (AegisPolicyRegistry) {
        if (address(policyRegistry) != address(0)) {
            return policyRegistry;
        }
        try IPolicyRegistryProvider(address(safetyPlane)).policyRegistry() returns (
            AegisPolicyRegistry resolved
        ) {
            return resolved;
        } catch {
            return AegisPolicyRegistry(address(0));
        }
    }

    /// @notice Configura a imposição fail-closed de vivacidade por heartbeat Juno `x/clock` v2 e seu TTL.
    function setHeartbeatConfig(bool enforced, uint64 ttlSeconds) external onlyDeployer {
        heartbeatEnforced = enforced;
        heartbeatTtlSeconds = ttlSeconds;
        emit HeartbeatConfigUpdated(enforced, ttlSeconds);
    }

    /// @notice Configura o endereço do relayer autorizado a registrar heartbeats monotônicos da Juno.
    function setHeartbeatRelayer(address relayer) external onlyDeployer {
        if (relayer == address(0)) revert ZeroAddress();
        address previous = heartbeatRelayer;
        heartbeatRelayer = relayer;
        emit HeartbeatRelayerUpdated(previous, relayer);
    }

    /// @notice Registra um novo heartbeat monotônico vindo do supervisor Juno `x/clock` v2.
    function recordHeartbeat(uint64 junoHeight, uint64 junoTimestamp, bytes32 proofHash) external {
        if (msg.sender != heartbeatRelayer) revert UnauthorizedHeartbeatRelayer();
        if (junoHeight <= lastHeartbeatBlockHeight) {
            revert NonMonotonicHeartbeatHeight(junoHeight, lastHeartbeatBlockHeight);
        }
        if (junoTimestamp == 0 || junoTimestamp < lastHeartbeatTimestamp) {
            revert NonMonotonicHeartbeatTimestamp(junoTimestamp, lastHeartbeatTimestamp);
        }
        uint256 maxAllowed = block.timestamp + uint256(MAX_HEARTBEAT_FUTURE_SKEW_SECONDS);
        if (uint256(junoTimestamp) > maxAllowed) {
            revert HeartbeatTimestampTooFarInFuture(junoTimestamp, maxAllowed);
        }
        if (proofHash == bytes32(0)) revert InvalidHeartbeatProofHash();

        lastHeartbeatBlockHeight = junoHeight;
        lastHeartbeatTimestamp = junoTimestamp;
        lastHeartbeatProofHash = proofHash;

        emit HeartbeatRecorded(junoHeight, junoTimestamp, proofHash, msg.sender);
    }

    /// @notice Retorna true se o heartbeat estiver fresco (ou se a imposição estiver desativada).
    function isHeartbeatFresh() public view returns (bool) {
        if (!heartbeatEnforced) {
            return true;
        }
        if (lastHeartbeatTimestamp == 0 || heartbeatTtlSeconds == 0) {
            return false;
        }
        return block.timestamp <= uint256(lastHeartbeatTimestamp) + uint256(heartbeatTtlSeconds);
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura de ação tipada (inclui `actionType`, `dappName` e `skillHash`).
    function computeTypedMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        ActionType actionType,
        string calldata dappName,
        bytes32 skillHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                proposalHash,
                modelId,
                nonce,
                keccak256(prompt),
                actionType,
                keccak256(bytes(dappName)),
                skillHash
            )
        );
    }

    /// @notice Calcula o digest canônico separado por domínio para assinatura da ação.
    function computeMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                proposalHash,
                modelId,
                nonce,
                keccak256(prompt)
            )
        );
    }

    /// @notice Calcula o digest canônico separado por domínio vinculando `skillId` e `skillHash` à assinatura da ação.
    function computeMessageHash(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes32 skillId,
        bytes32 skillHash
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                block.chainid,
                address(this),
                gateVersion,
                policyId,
                proposalHash,
                modelId,
                nonce,
                keccak256(prompt),
                skillId,
                skillHash
            )
        );
    }

    /// @notice Executa uma ação condicionada à aprovação integral do pipeline M1.
    /// @dev Qualquer rejeição (REJECTED_*) retorna imediatamente sem invocar IChatModel.chat().
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        // 0. Guarda fail-closed de vivacidade por heartbeat Juno x/clock v2 (antes do SafetyPlane)
        if (!isHeartbeatFresh()) {
            return _rejected(ReasonCodes.REJECTED_INDETERMINATE);
        }

        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));

        // 1. Verificação única do plano de segurança (M1: antes de qualquer verificador ou chat())
        {
            (bool allowed, bytes32 safetyReason) =
                safetyPlane.evaluateAction(proposalHash, modelId, signerKey);
            if (!allowed) {
                return _rejected(safetyReason);
            }
        }

        // 2. Verificação de assinatura via tabela leve de despacho
        {
            bytes32 messageHash = computeMessageHash(proposalHash, modelId, nonce, prompt);
            (bool validSig, bytes32 verifyReason) =
                _verifySignature(messageHash, signature, pubkey, signatureScheme);
            if (!validSig) {
                return _rejected(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        if (nonce <= lastNonce[signerKey]) {
            return _rejected(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Resolução do modelo via ModelRegistry
        address modelAddr = modelRegistry.resolve(modelId);
        if (modelAddr == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 5. Registro do nonce monotônico e invocação de IChatModel.chat(bytes)
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        // 6. Ancoragem do recibo (ReceiptAnchored) — formato S3 preservado integralmente
        bytes32 replyHash = keccak256(answer.reply);
        bytes32 receiptHash = keccak256(
            abi.encode(
                proposalHash,
                modelId,
                nonce,
                answer.seed,
                replyHash,
                gateVersion,
                policyId,
                signatureScheme
            )
        );

        // O evento ReceiptAnchored depende de answer.seed e answer.reply retornados por IChatModel.chat (view),
        // e lastNonce já foi atualizado antes da chamada externa.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash,
            proposalHash,
            modelId,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            signatureScheme
        );

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, modelId, answer.seed);
            assert(anchoredSeq > 0 && newMmrRoot != bytes32(0) && (anchoredSeq == 1 || parentHash != bytes32(0)));
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply
        });
    }

    /// @notice Executa uma ação vinculada a `(skillId, skillHash)` com verificação fail-closed em `PinnedSkillRegistry`.
    /// @dev Rejeita antes de mutar `lastNonce` e antes de invocar `IChatModel.chat(prompt)` caso o skill
    ///      não esteja pinado, esteja revogado (incluindo timelock de 48h expirado) ou apresente hash divergente.
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme,
        bytes32 skillId,
        bytes32 skillHash
    ) external returns (GateResult memory result) {
        // 0. Guarda fail-closed de vivacidade por heartbeat Juno x/clock v2 (antes do SafetyPlane)
        if (!isHeartbeatFresh()) {
            return _rejected(ReasonCodes.REJECTED_INDETERMINATE);
        }

        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));

        // 1. Verificação única do plano de segurança (M1: antes de qualquer verificador ou chat())
        {
            (bool allowed, bytes32 safetyReason) =
                safetyPlane.evaluateAction(proposalHash, modelId, signerKey);
            if (!allowed) {
                return _rejected(safetyReason);
            }
        }

        // 2. Verificação de assinatura sobre digest vinculando `skillId` e `skillHash`
        {
            bytes32 messageHash =
                computeMessageHash(proposalHash, modelId, nonce, prompt, skillId, skillHash);
            (bool validSig, bytes32 verifyReason) =
                _verifySignature(messageHash, signature, pubkey, signatureScheme);
            if (!validSig) {
                return _rejected(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        if (nonce <= lastNonce[signerKey]) {
            return _rejected(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Verificação fail-closed do skill pinado em PinnedSkillRegistry (antes de mutar nonce ou chamar chat())
        {
            (bool skillValid, bytes32 skillReason) = _verifySkill(skillId, skillHash);
            if (!skillValid) {
                return _rejected(skillReason);
            }
        }

        // 5. Resolução do modelo via ModelRegistry
        address modelAddr = modelRegistry.resolve(modelId);
        if (modelAddr == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 6. Registro do nonce monotônico e invocação de IChatModel.chat(bytes)
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        // 7. Ancoragem do recibo (ReceiptAnchored)
        bytes32 replyHash = keccak256(answer.reply);
        bytes32 receiptHash = keccak256(
            abi.encode(
                proposalHash,
                modelId,
                nonce,
                answer.seed,
                replyHash,
                gateVersion,
                policyId,
                signatureScheme,
                skillId,
                skillHash
            )
        );

        // O evento ReceiptAnchored depende de answer.seed e answer.reply retornados por IChatModel.chat (view),
        // e lastNonce já foi atualizado antes da chamada externa.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash,
            proposalHash,
            modelId,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            signatureScheme
        );

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, modelId, answer.seed);
            assert(
                anchoredSeq > 0 && newMmrRoot != bytes32(0)
                    && (anchoredSeq == 1 || parentHash != bytes32(0))
            );
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply
        });
    }

    /// @notice Executa uma ação condicionada ao pipeline M1 e à verificação fail-closed de `(skillId, skillHash)` no `AegisPolicyRegistry`.
    /// @dev Valida o skill antes de atualizar `lastNonce` ou invocar `IChatModel.chat(prompt)`.
    function executeAction(
        bytes32 proposalHash,
        bytes32 modelId,
        uint256 nonce,
        bytes calldata prompt,
        bytes32 skillId,
        bytes32 skillHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) external returns (GateResult memory result) {
        // 0. Guarda fail-closed de vivacidade por heartbeat Juno x/clock v2 (antes do SafetyPlane)
        if (!isHeartbeatFresh()) {
            return _rejected(ReasonCodes.REJECTED_INDETERMINATE);
        }

        bytes32 signerKey = keccak256(abi.encodePacked(signatureScheme, pubkey));

        // 1. Verificação única do plano de segurança (M1: antes de qualquer verificador ou chat())
        {
            (bool allowed, bytes32 safetyReason) =
                safetyPlane.evaluateAction(proposalHash, modelId, signerKey);
            if (!allowed) {
                return _rejected(safetyReason);
            }
        }

        // 2. Verificação de assinatura vinculada a (skillId, skillHash)
        {
            bytes32 messageHash =
                computeMessageHash(proposalHash, modelId, nonce, prompt, skillId, skillHash);
            (bool validSig, bytes32 verifyReason) =
                _verifySignature(messageHash, signature, pubkey, signatureScheme);
            if (!validSig) {
                return _rejected(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        if (nonce <= lastNonce[signerKey]) {
            return _rejected(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Verificação fail-closed de skill no AegisPolicyRegistry antes de atualizar lastNonce ou chamar chat()
        {
            (bool skillAllowed, bytes32 skillReason) = _verifyAegisSkill(skillId, skillHash);
            if (!skillAllowed) {
                return _rejected(skillReason);
            }
        }

        // 5. Resolução do modelo via ModelRegistry
        address modelAddr = modelRegistry.resolve(modelId);
        if (modelAddr == address(0)) {
            return _rejected(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 6. Registro do nonce monotônico e invocação de IChatModel.chat(bytes)
        lastNonce[signerKey] = nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(prompt);

        // 7. Ancoragem do recibo vinculando skillId e skillHash
        bytes32 replyHash = keccak256(answer.reply);
        bytes32 receiptHash = keccak256(
            abi.encode(
                proposalHash,
                modelId,
                nonce,
                answer.seed,
                replyHash,
                gateVersion,
                policyId,
                signatureScheme,
                skillId,
                skillHash
            )
        );

        // O evento ReceiptAnchored depende de answer.seed e answer.reply retornados por IChatModel.chat (view),
        // e lastNonce já foi atualizado antes da chamada externa.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash,
            proposalHash,
            modelId,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            signatureScheme
        );

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, modelId, answer.seed);
            assert(
                anchoredSeq > 0 && newMmrRoot != bytes32(0)
                    && (anchoredSeq == 1 || parentHash != bytes32(0))
            );
        }

        return GateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply
        });
    }

    /// @notice Executa uma ação tipada (`CHAT` ou `TOOL_CALL`) aplicando verificação fail-closed de skill pinado para `TOOL_CALL`.
    /// @dev Para `ActionType.TOOL_CALL`, exige `skillHash != bytes32(0)` e `pinnedSkillRegistry.isPinned(dappName, skillHash)`;
    ///      caso contrário retorna `REJECTED_UNPINNED_SKILL` sem consumir nonce nem invocar `IChatModel.chat()`.
    function executeTypedAction(TypedActionRequest calldata req)
        external
        returns (TypedGateResult memory result)
    {
        // 0. Guarda fail-closed de vivacidade por heartbeat Juno x/clock v2 (antes do SafetyPlane)
        if (!isHeartbeatFresh()) {
            return _rejectedTyped(ReasonCodes.REJECTED_INDETERMINATE);
        }

        bytes32 signerKey = keccak256(abi.encodePacked(req.signatureScheme, req.pubkey));

        // 1. Verificação única do plano de segurança (M1: antes de qualquer verificador ou chat())
        {
            (bool allowed, bytes32 safetyReason) =
                safetyPlane.evaluateAction(req.proposalHash, req.modelId, signerKey);
            if (!allowed) {
                return _rejectedTyped(safetyReason);
            }
        }

        // 2. Verificação de assinatura sobre digest separado por domínio (inclui actionType, dappName e skillHash)
        {
            bytes32 messageHash = computeTypedMessageHash(
                req.proposalHash,
                req.modelId,
                req.nonce,
                req.prompt,
                req.actionType,
                req.dappName,
                req.skillHash
            );
            (bool validSig, bytes32 verifyReason) =
                _verifySignature(messageHash, req.signature, req.pubkey, req.signatureScheme);
            if (!validSig) {
                return _rejectedTyped(verifyReason);
            }
        }

        // 3. Verificação monotônica de nonce por signatário + esquema
        if (req.nonce <= lastNonce[signerKey]) {
            return _rejectedTyped(ReasonCodes.REJECTED_REPLAY_NONCE);
        }

        // 4. Verificação fail-closed de pin de skill para ActionType.TOOL_CALL
        {
            (bool skillValid, bytes32 skillReason) =
                _verifySkillPin(req.actionType, req.dappName, req.skillHash);
            if (!skillValid) {
                return _rejectedTyped(skillReason);
            }
        }

        // 5. Resolução do modelo via ModelRegistry
        address modelAddr = modelRegistry.resolve(req.modelId);
        if (modelAddr == address(0)) {
            return _rejectedTyped(ReasonCodes.REJECTED_UNKNOWN_MODEL);
        }

        // 6. Registro do nonce monotônico e invocação de IChatModel.chat(bytes)
        lastNonce[signerKey] = req.nonce;
        IChatModel.Answer memory answer = IChatModel(modelAddr).chat(req.prompt);

        // 7. Ancoragem do recibo incluindo skillHash para auditoria independente
        bytes32 replyHash = keccak256(answer.reply);
        bytes32 receiptHash = keccak256(
            abi.encode(
                req.proposalHash,
                req.modelId,
                req.nonce,
                answer.seed,
                replyHash,
                gateVersion,
                policyId,
                req.signatureScheme,
                req.actionType,
                keccak256(bytes(req.dappName)),
                req.skillHash
            )
        );

        // O evento depende de answer.seed e answer.reply retornados por IChatModel.chat (view),
        // e lastNonce já foi atualizado antes da chamada externa.
        // forge-lint: disable-next-line(reentrancy-events)
        emit ActionReceiptAnchored(
            receiptHash,
            req.proposalHash,
            req.modelId,
            req.actionType,
            req.dappName,
            req.skillHash,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            req.signatureScheme
        );

        // forge-lint: disable-next-line(reentrancy-events)
        emit ReceiptAnchored(
            receiptHash,
            req.proposalHash,
            req.modelId,
            answer.seed,
            replyHash,
            gateVersion,
            policyId,
            req.signatureScheme
        );

        if (address(receiptAnchor) != address(0)) {
            (uint64 anchoredSeq, bytes32 parentHash, bytes32 newMmrRoot) =
                receiptAnchor.anchorReceipt(receiptHash, req.modelId, answer.seed);
            assert(
                anchoredSeq > 0 && newMmrRoot != bytes32(0)
                    && (anchoredSeq == 1 || parentHash != bytes32(0))
            );
        }

        return TypedGateResult({
            approved: true,
            reasonCode: ReasonCodes.APPROVED,
            receiptHash: receiptHash,
            chatSeed: answer.seed,
            replyHash: replyHash,
            reply: answer.reply,
            skillHash: req.skillHash
        });
    }

    /// @dev Verifica em modo fail-closed o pin de skill para ações `ActionType.TOOL_CALL`.
    ///      Delega a `_verifySkill(keccak256(bytes(dappName)), skillHash)`. Ações diferentes de `TOOL_CALL` não exigem pin.
    function _verifySkillPin(
        ActionType actionType,
        string calldata dappName,
        bytes32 skillHash
    ) internal view returns (bool valid, bytes32 reasonCode) {
        if (actionType != ActionType.TOOL_CALL) {
            return (true, ReasonCodes.APPROVED);
        }
        if (bytes(dappName).length == 0) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
        return _verifySkill(keccak256(bytes(dappName)), skillHash);
    }

    /// @dev Verifica em modo fail-closed `(skillId, skillHash)` no `PinnedSkillRegistry`.
    ///      Rejeita caso o registro não esteja configurado, possua código vazio ou reverta em `verifySkill`.
    function _verifySkill(bytes32 skillId, bytes32 skillHash)
        internal
        view
        returns (bool valid, bytes32 reasonCode)
    {
        address registryAddr = address(pinnedSkillRegistry);
        if (registryAddr == address(0) || registryAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
        try pinnedSkillRegistry.verifySkill(skillId, skillHash) returns (
            bool allowed, bytes32 registryReason
        ) {
            if (!allowed) {
                return (
                    false,
                    registryReason == bytes32(0)
                        ? ReasonCodes.REJECTED_UNPINNED_SKILL
                        : registryReason
                );
            }
            if (skillHash == bytes32(0)) {
                return (false, ReasonCodes.REJECTED_SKILL_HASH_MISMATCH);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
    }

    /// @dev Valida `(skillId, skillHash)` em modo fail-closed no `AegisPolicyRegistry` resolvido.
    function _verifyAegisSkill(bytes32 skillId, bytes32 skillHash)
        internal
        view
        returns (bool allowed, bytes32 reasonCode)
    {
        AegisPolicyRegistry registry = resolvePolicyRegistry();
        address registryAddr = address(registry);
        if (registryAddr == address(0) || registryAddr.code.length == 0) {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }

        try registry.verifySkill(skillId, skillHash) returns (bool ok, bytes32 reason) {
            if (!ok) {
                return (false, reason == bytes32(0) ? ReasonCodes.REJECTED_UNPINNED_SKILL : reason);
            }
            return (true, ReasonCodes.APPROVED);
        } catch {
            return (false, ReasonCodes.REJECTED_UNPINNED_SKILL);
        }
    }

    function _verifySignature(
        bytes32 messageHash,
        bytes calldata signature,
        bytes calldata pubkey,
        bytes32 signatureScheme
    ) private view returns (bool valid, bytes32 reasonCode) {
        if (signatureScheme == ReasonCodes.SCHEME_EIP1271) {
            return _verifyEip1271(messageHash, signature, pubkey);
        }

        if (signatureScheme == ReasonCodes.SCHEME_P256_SECP256R1) {
            if (rip7212Enabled || p256StylusVerifier != address(0)) {
                return _verifyP256(messageHash, signature, pubkey);
            }
            address p256Verifier = verifiers[signatureScheme];
            if (p256Verifier != address(0)) {
                return ISignatureVerifier(p256Verifier).verify(
                    messageHash, signature, pubkey, signatureScheme
                );
            }
            return signatureVerifier.verify(messageHash, signature, pubkey, signatureScheme);
        }

        address verifier = verifiers[signatureScheme];
        if (verifier == address(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        return ISignatureVerifier(verifier).verify(messageHash, signature, pubkey, signatureScheme);
    }

    /// @dev Verificação inline EIP-1271 com staticcall limitado por gás e imune a return-bomb.
    function _verifyEip1271(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        private
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (pubkey.length != 20) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // Conversão segura para bytes20 porque pubkey.length == 20 foi validado acima.
        // forge-lint: disable-next-line(unsafe-typecast)
        address wallet = address(bytes20(pubkey));
        if (wallet == address(0) || wallet.code.length == 0) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        bytes memory payload =
            abi.encodeWithSelector(IERC1271.isValidSignature.selector, messageHash, signature);
        bool callOk;
        uint256 returnSize;
        bytes32 returnedWord = bytes32(0);

        assembly {
            callOk := staticcall(
                EIP1271_GAS_CAP,
                wallet,
                add(payload, 0x20),
                mload(payload),
                0x00,
                0x20
            )
            returnSize := returndatasize()
            if eq(returnSize, 0x20) {
                returnedWord := mload(0x00)
            }
        }

        if (!callOk || returnSize != 32 || returnedWord != bytes32(EIP1271_MAGIC_VALUE)) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        return (true, ReasonCodes.APPROVED);
    }

    /// @dev Verificação P-256 com normalização low-s, checagem canônica de coordenadas,
    ///      caminho rápido opcional RIP-7212 (0x0100) e fallback para P256StylusVerifier.
    function _verifyP256(bytes32 messageHash, bytes calldata signature, bytes calldata pubkey)
        private
        view
        returns (bool valid, bytes32 reasonCode)
    {
        if (!rip7212Enabled && p256StylusVerifier == address(0)) {
            return signatureVerifier.verify(
                messageHash, signature, pubkey, ReasonCodes.SCHEME_P256_SECP256R1
            );
        }

        if (signature.length != 64 || pubkey.length != 64) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        bytes32 r;
        bytes32 s;
        bytes32 qx;
        bytes32 qy;
        assembly {
            r := calldataload(signature.offset)
            s := calldataload(add(signature.offset, 0x20))
            qx := calldataload(pubkey.offset)
            qy := calldataload(add(pubkey.offset, 0x20))
        }

        // Defesa em profundidade: exige 1 <= r < N, low-s (1 <= s <= N/2) e coordenadas canônicas < P.
        if (
            uint256(r) == 0 || uint256(r) >= P256_N || uint256(s) == 0 || uint256(s) > P256_HALF_N
                || uint256(qx) >= P256_P || uint256(qy) >= P256_P || (qx == bytes32(0) && qy == bytes32(0))
        ) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        // Caminho rápido opcional RIP-7212 (0x0100) quando habilitado na cadeia.
        if (rip7212Enabled) {
            address precompile = RIP7212_PRECOMPILE;
            bytes memory precompileInput = abi.encode(messageHash, r, s, qx, qy);
            bool precompileOk;
            uint256 precompileRetSize;
            uint256 precompileWord = 0;

            assembly {
                precompileOk := staticcall(
                    gas(),
                    precompile,
                    add(precompileInput, 0x20),
                    mload(precompileInput),
                    0x00,
                    0x20
                )
                precompileRetSize := returndatasize()
                if eq(precompileRetSize, 0x20) {
                    precompileWord := mload(0x00)
                }
            }

            if (precompileOk && precompileRetSize == 32) {
                if (precompileWord == 1) {
                    return (true, ReasonCodes.APPROVED);
                }
                return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
            }
        }

        address stylusVerifier = p256StylusVerifier;
        if (stylusVerifier == address(0)) {
            return (false, ReasonCodes.REJECTED_UNSUPPORTED_SIGNATURE_SCHEME);
        }

        bytes memory stylusCalldata =
            abi.encodeWithSelector(IP256StylusVerifier.verify.selector, messageHash, r, s, qx, qy);
        bool stylusOk;
        uint256 stylusRetSize;
        uint256 stylusWord = 0;

        assembly {
            stylusOk := staticcall(
                P256_STYLUS_GAS_CAP,
                stylusVerifier,
                add(stylusCalldata, 0x20),
                mload(stylusCalldata),
                0x00,
                0x20
            )
            stylusRetSize := returndatasize()
            if eq(stylusRetSize, 0x20) {
                stylusWord := mload(0x00)
            }
        }

        if (!stylusOk || stylusRetSize != 32 || stylusWord != 1) {
            return (false, ReasonCodes.REJECTED_INVALID_SIGNATURE);
        }

        return (true, ReasonCodes.APPROVED);
    }

    function _rejected(bytes32 reasonCode) private pure returns (GateResult memory) {
        return GateResult({
            approved: false,
            reasonCode: reasonCode,
            receiptHash: bytes32(0),
            chatSeed: bytes32(0),
            replyHash: bytes32(0),
            reply: ""
        });
    }

    function _rejectedTyped(bytes32 reasonCode) private pure returns (TypedGateResult memory) {
        return TypedGateResult({
            approved: false,
            reasonCode: reasonCode,
            receiptHash: bytes32(0),
            chatSeed: bytes32(0),
            replyHash: bytes32(0),
            reply: "",
            skillHash: bytes32(0)
        });
    }
}
