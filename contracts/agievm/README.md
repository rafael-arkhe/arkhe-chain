# AGIEVM Stage 0 — Walking Skeleton On-Chain (M0 + M1)

Subárvore Foundry isolada do esqueleto inicial (**Stage 0**) do `AGIEVM` dentro de `rafael-arkhe/arkhe-chain`, totalmente independente do workspace Rust `arkhe-core`.

## Escopo Implementado (M0 + M1)

- **M0 (Subárvore Foundry isolada + CI verde):**
  - Projeto Foundry autocontido em `contracts/agievm/` (`solc 0.8.28`, `evm_version = "cancun"`, `via_ir = true`), utilizando `ECDSA.sol` do OpenZeppelin Contracts v5.3.0 (MIT, SHA-256 `0964ddd02f4a7a8cf9ba130e3aeead588ca3d425d5bc13cc4221358c69108ed0`).
  - Workflow dedicado de CI em `.github/workflows/agievm-contracts.yml` executando `forge build --force` e `forge test -vv`.
- **M1 (Contratos, interfaces e 8 testes Foundry obrigatórios):**
  - `src/IChatModel.sol`: assinatura exata do whitepaper ChatEVM (`Answer{read, reply, seed}`, `chat(bytes)`, `replay(bytes,bytes32)`, `card()`).
  - `src/MockChatModel.sol`: implementação determinística de `IChatModel` para testes e ambiente local.
  - `src/ISignatureVerifier.sol`: interface desacoplada `verify(bytes32,bytes,bytes,bytes32)`.
  - `src/ECDSAVerifier.sol`: implementa `ISignatureVerifier` com OpenZeppelin `ECDSA.tryRecover` (exigindo `s` na metade inferior e `v ∈ {27, 28}`, nunca `ecrecover` direto) e rejeição prévia de esquemas não suportados (como `ED25519`) com `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`.
  - `src/SafetyPlaneStub.sol`: stub explícito do Stage 0 (`IS_STAGE0_STUB = true`), aprovando por padrão com controles restritos ao `deployer` para simular vetos (`REJECTED_SAFETY_PLANE`).
  - `src/ModelRegistry.sol`: registro imutável (sem proxy) com `resolve(bytes32)` e `setModel(bytes32,address)` restrito ao `deployer`.
  - `src/ActionGate.sol`: impõe a ordem estrita `SafetyPlaneStub.isActionAllowed` → `ISignatureVerifier.verify` → verificação monotônica de nonce → `ModelRegistry.resolve(modelId)` → `IChatModel.chat(bytes)`, garantindo que nenhuma rejeição (`REJECTED_*`) invoque `IChatModel.chat()`, e emite `ReceiptAnchored`.

## Compilação e Testes Locais

```bash
cd contracts/agievm
forge build --force
forge test -vv
```

## Deploy Local no Anvil

Em um terminal, inicie o nó local `anvil`:

```bash
anvil --port 8545
```

Em outro terminal, execute o script determinístico `DeployLocal.s.sol` (usando a conta padrão `#0` do Anvil, apenas para desenvolvimento local):

```bash
cd contracts/agievm
forge script script/DeployLocal.s.sol:DeployLocal \
  --rpc-url http://127.0.0.1:8545 \
  --broadcast
```

### Endereços Determinísticos no Anvil Local (`chainId = 31337`, conta `#0`)

| Contrato | Endereço Local (Anvil) |
| --- | --- |
| `SafetyPlaneStub` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| `ECDSAVerifier` | `0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512` |
| `ModelRegistry` | `0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0` |
| `MockChatModel` | `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9` |
| `ActionGate` | `0x5FC8d32690cc91D4c39d9d3abcBD16989F875707` |

## Hashes de ABI (`keccak256` e `SHA-256`)

Os hashes abaixo são calculados sobre o JSON canônico minificado do campo `abi` de cada artefato em `out/<Contrato>.sol/<Contrato>.json` (`json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8):

| Contrato / Interface | `keccak256` | `SHA-256` |
| --- | --- | --- |
| `IChatModel` | `0xd74ac2b444044f882e7ab7fa45377d3f886cad0979f7ccef78c3bb8d881b0cce` | `e636aa577d69f609349a613dbac637f0a80c5e7f5adb7c4d29007d5d2f31868b` |
| `MockChatModel` | `0x8b6734917d45a371cfacdc005f7bc32edad58987c39340b261857674f0e4558a` | `aff0a6d1a7dccde398a8031d1b9d2230224622d83030359d5655814d6486a570` |
| `ISignatureVerifier` | `0x5b4417736d075fd56bc364fb8dc894b7182d41f1ff97a1bce1b6826559acdfef` | `dd29ee0a42bab4a7c7b658f3858561be49a55dec92a4cdf90f69fa29c7275701` |
| `ECDSAVerifier` | `0x4c6fc11d9e0148736ef3a1a0b7ab5f90a5000166cc57464c5701192e3848a9b8` | `36b190d2b7aaf7f2f68d54488f0bc9d24dd3afd00ed924f858a322dd29793174` |
| `SafetyPlaneStub` | `0x653ba5ab8c0b0e746b48c600eb7d8a879bfb947e8390c5e83af403eda0234a9f` | `3993dd25d974dab1d7773e791900074a4f7f1e7522b997969a6192022b2e512b` |
| `ModelRegistry` | `0x4b7dedf1fea69575f6acca003d3f67beb9b95dabcabd592e74ce97e283cdf8f4` | `9c7c72b5bbe24c1a962d408305bf683a878b634d4c8f1111e3f34abf59f373a0` |
| `ActionGate` | `0xa55eb475f010d51ea19107f10282464c236a60d6e5c61b18081e2486457b99a7` | `de0c338a93109390b29455687ea90c33c373878ed56fcc48fb93e47f5f171ccf` |

## Escopo Stage 3 — Roteador Modular, Registro Aegis e `SafetyPlane`

Além dos contratos do Stage 0 (M0 + M1), esta subárvore entrega os componentes de conformidade do **Stage 3**:

- `src/ISafetyPlane.sol`: interface canônica compartilhada entre `SafetyPlaneStub` (Stage 0) e `SafetyPlane` (Stage 3), preservando a ordem M1 (`ISafetyPlane -> ActionGate -> IChatModel.chat()`).
- `src/IERC1271.sol` e `src/EIP1271Verifier.sol`: verificação EIP-1271 com `staticcall` limitado por teto de gás e janela fixa de 32 bytes, aceitando exclusivamente `0x1626ba7e` e rejeitando mutações de estado, reversões e retornos inválidos com `REJECTED_INVALID_SIGNATURE`.
- `src/P256Verifier.sol`: verificação secp256r1 (P-256) com normalização obrigatória de `low-s`, chamada ao precompilado RIP-7212 em `0x0100` (`(hash, r, s, x, y)`) e fallback em Solidity puro quando `0x0100` retorna bytes vazios.
- `src/SignatureVerifierRouter.sol`: roteador determinístico por tag de esquema atrás de `ISignatureVerifier`, despachando `ECDSA_SECP256K1`, `EIP1271` e `P256_SECP256R1` e rejeitando esquemas não suportados com `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`.
- `src/AegisPolicyRegistry.sol`: registro imutável e versionado de políticas (`policyId`, `modelId`, `riskLevel`, `actionScope`, `expiresAt`), afirmações tipadas (`TypedClaim`) e arestas tipadas (`EdgeKind`) conforme o whitepaper Cathedral-Arkhe, com eventos somente-acréscimo.
- `src/SafetyPlane.sol`: plano de segurança de produção (`IS_STAGE0_STUB = false`) que avalia disjuntor de guardiões, vetos, versão ativa de política Aegis, lista de permissão de modelos e orçamento de ações por janela antes de `ActionGate` validar assinaturas ou invocar `IChatModel.chat()`.

## Próximos Marcos (Fora do Escopo deste PR)

- **M2** (`test_gate_path.py` e `verify_receipt.py`) e **M4** (teste fork em bloco fixado contra o ChatEVM na Arbitrum Sepolia) serão entregues em PRs subsequentes.
- Verificação criptográfica Ed25519 on-chain, rollback de estado e qualquer replicação em `quadratic-agi` permanecem explicitamente fora de escopo do Stage 0 (M0 + M1).
