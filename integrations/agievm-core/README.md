# AGIEVM Core (Stage 0) — Subárvore Foundry Isolada

Subárvore Foundry modular e isolada para os contratos **Stage 0** do `AGIEVM` em `integrations/agievm-core/`, sem dependência do workspace Rust `arkhe-core`, sem submódulos Git externos e preservando compatibilidade estrita com a ABI do whitepaper **ChatEVM**.

## Arquitetura Modular (Stage 0)

| Arquivo | Função |
| --- | --- |
| `src/IChatModel.sol` | Interface canônica ChatEVM (`struct Answer { bytes read; bytes reply; bytes32 seed; }`, `chat(bytes)`, `replay(bytes,bytes32)`, `card()`). |
| `src/ActionGate.sol` | Portão de execução com referências `immutable` às interfaces `ISafetyPlane`, `IVerifier` e `IModelRegistry`. Impõe a ordem estrita `plano de segurança -> gate -> execução` (costura S2) e emite o recibo S3 `ReceiptAnchored` contendo `chatSeed` e `modelId`. |
| `src/ECDSAVerifier.sol` | Implementação `IVerifier` usando `ECDSA.sol` vendorizado do OpenZeppelin (`lib/openzeppelin/ECDSA.sol`, SHA-256 `0964ddd02f4a7a8cf9ba130e3aeead588ca3d425d5bc13cc4221358c69108ed0`), impondo `low-s` e `v ∈ {27, 28}` (nunca `ecrecover` direto). |
| `src/ModelRegistry.sol` | Registro imutável (`IModelRegistry`), sem proxy nem ganchos de atualização, que mapeia `bytes32 modelId -> address` em modo `write-once`. |
| `src/SafetyPlaneStub.sol` | Stub explícito do Stage 0 (`ISafetyPlane`, `IS_STAGE0_STUB = true`) que aprova por padrão e permite vetos controlados pelo `deployer` nos testes M1. |
| `src/ISafetyPlane.sol`, `src/IVerifier.sol`, `src/IModelRegistry.sol`, `src/ReasonCodes.sol`, `src/MockChatModel.sol` | Interfaces modulares, códigos canônicos de decisão (`APPROVED`, `REJECTED_*`) e modelo determinístico para testes offline. |

## Compilação e Testes Offline (Sem Rust e Sem Rede)

Pré-requisito: Foundry `v1.10.1` (`solc 0.8.28`, `evm_version = "cancun"`).

```bash
cd integrations/agievm-core
forge build --force
forge test -vv
```

Por padrão, quando `RPC_URL` não está definido, o teste fork **M4** (`test/ChatEvmForkReplay.t.sol`) retorna de forma opt-in sem acessar a rede, mantendo a execução local e o CI rápidos e determinísticos.

## Teste Fork M4 (Arbitrum Sepolia — `replay()`)

Para validar `IChatModel.replay(prompt, chatSeed)` em um bloco fixado da **Arbitrum Sepolia** contra o contrato front door do ChatEVM (`0x3165ad...`), defina `RPC_URL`, `PINNED_BLOCK` e `CHATEVM_MODEL_ADDRESS` (substituindo pelo endereço completo de 40 caracteres hexadecimais do contrato `0x3165ad...` na Arbitrum Sepolia):

```bash
cd integrations/agievm-core
RPC_URL="https://sepolia-rollup.arbitrum.io/rpc" \
PINNED_BLOCK=123456789 \
CHATEVM_MODEL_ADDRESS="0x3165ad0000000000000000000000000000000000" \
forge test -vv --match-path test/ChatEvmForkReplay.t.sol
```

Opcionalmente, para auditar um recibo já capturado externamente sem reexecutar `chat()`, informe também `M4_PROMPT`, `M4_CHAT_SEED` e `M4_EXPECTED_REPLY_HASH`:

```bash
cd integrations/agievm-core
RPC_URL="https://sepolia-rollup.arbitrum.io/rpc" \
PINNED_BLOCK=123456789 \
CHATEVM_MODEL_ADDRESS="0x3165ad0000000000000000000000000000000000" \
M4_PROMPT="hello" \
M4_CHAT_SEED="0x..." \
M4_EXPECTED_REPLY_HASH="0x..." \
forge test -vv --match-path test/ChatEvmForkReplay.t.sol
```

## Garantias de Segurança (Stage 0)

- **Costura S2 (`safety plane -> gate -> execution`)**: qualquer rejeição (`REJECTED_SAFETY_PLANE`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`, `REJECTED_REPLAY_NONCE`, `REJECTED_UNKNOWN_MODEL`) encerra a execução antes de invocar `IChatModel.chat()`.
- **Canonicalização ECDSA**: assinaturas `high-s` ou com `v ∉ {27, 28}` são rejeitadas com `REJECTED_INVALID_SIGNATURE` via OpenZeppelin `ECDSA.tryRecover`.
- **Recibo S3**: `ActionGate` emite `ReceiptAnchored` com `chatSeed` e `modelId`, permitindo rederivação e auditoria externa sem importar `arkhe`.
- **Imutabilidade**: `ModelRegistry` não utiliza proxy nem `delegatecall`, e cada entrada `modelId -> address` é imutável após o registro.
