# AGIEVM Stage 0 — `ActionGate` Monolítico Mínimo (`integrations/agievm-core`)

Subárvore Foundry isolada do núcleo mínimo do **Stage 0** do AGIEVM em `rafael-arkhe/arkhe-chain`, sem dependência do workspace Rust `arkhe-core` e sem submódulos Git.

## Arquitetura

Para reduzir o número de deploys e o custo de gas por chamada no Stage 0, `ECDSAVerifier.sol` e `ModelRegistry.sol` são mantidos como arquivos-fonte distintos, porém compilados diretamente dentro de `ActionGate.sol`:

- `src/IChatModel.sol`: ABI canônica do whitepaper ChatEVM (`Answer{read, reply, seed}`, `chat(bytes)`, `replay(bytes,bytes32)` e `card()`).
- `src/ReasonCodes.sol`: códigos canônicos de decisão (`APPROVED`, `REJECTED_SAFETY_PLANE`, `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`, `REJECTED_INVALID_SIGNATURE`, `REJECTED_REPLAY_NONCE`, `REJECTED_UNKNOWN_MODEL`) e esquemas de assinatura (`ECDSA_SECP256K1`, `ED25519`).
- `src/ECDSAVerifier.sol`: biblioteca Solidity interna que envolve o `ECDSA.sol` vendorizado do OpenZeppelin (MIT, em `lib/openzeppelin-contracts/`), exigindo `s` na metade inferior da ordem `secp256k1` e `v ∈ {27, 28}` (nunca invoca `ecrecover` diretamente).
- `src/ModelRegistry.sol`: contrato base abstrato, imutável e sem proxy, herdado por `ActionGate.sol`, que fixa os mapeamentos `modelId -> address` exclusivamente no construtor.
- `src/SafetyPlaneStub.sol`: contrato autônomo (`ISafetyPlane`) que aprova ações por padrão (`IS_STAGE0_STUB = true`) e permite substituição ou simulação de vetos em testes M1.
- `src/ActionGate.sol`: herda `ModelRegistry`, incorpora `ECDSAVerifier` e impõe a ordem estrita:
  1. `ISafetyPlane.isActionAllowed(proposalHash, modelId)` (veto M1 antes de qualquer checagem criptográfica);
  2. `ECDSAVerifier.verify(...)` (rejeita assinaturas inválidas ou `high-s` com `REJECTED_INVALID_SIGNATURE`);
  3. Verificação monotônica de `nonce` por signatário + esquema;
  4. Resolução imutável no `ModelRegistry` embutido;
  5. Invocação de `IChatModel.chat(prompt)` (garantindo zero chamadas em qualquer resultado `REJECTED_*`);
  6. Emissão do recibo S3 `ReceiptAnchored` contendo `chatSeed` e `modelId`.

### Deploy Mínimo do Stage 0 (2 Contratos)

O deploy do Stage 0 exige apenas **dois contratos**:

1. `SafetyPlaneStub` (sem argumentos no construtor);
2. `ActionGate(safetyPlane, gateVersion, policyId, modelIds, modelAddresses)` configurando os mapeamentos imutáveis `(modelId, address)` em uma única transação de construtor.

> Externalização do verificador e do registro para Stage 2 (`Ed25519` Stylus, `MetacognitiveGate`) e Stage 3 (`EIP-1271`/`P-256`) permanece explicitamente fora do escopo do Stage 0.

## Compilação e Testes Unitários

```bash
cd integrations/agievm-core
forge build --force
forge test -vv
```

Os testes unitários em `test/ActionGate.t.sol` utilizam cheatcodes `Vm` inline (sem `forge-std` ou submódulos) e validam:

- Execução aprovada e emissão do recibo S3 com `chatSeed` e `modelId`;
- Rejeição de assinaturas `high-s` e `v ∉ {27, 28}` com `REJECTED_INVALID_SIGNATURE` e zero chamadas a `IChatModel.chat()`;
- Não-execução S2 em todas as rejeições (`REJECTED_*`);
- Ordem de veto M1 (`SafetyPlaneStub` e substituto customizado `ISafetyPlane` interrompem antes da validação de assinatura e de `chat()`);
- Validações de imutabilidade no construtor de `ModelRegistry` e seletores exatos de `IChatModel`.

## Harness de Replay M4 na Arbitrum Sepolia

O arquivo `test/M4ArbitrumSepoliaReplay.t.sol` executa:

1. `test_m4_receipt_replay_invariants_local`: validação offline contínua (CI) da invariante `ActionGate -> ReceiptAnchored(chatSeed) -> IChatModel.replay(prompt, chatSeed)`.
2. `test_m4_arbitrum_sepolia_fork_replay`: harness de fork via `vm.createSelectFork(RPC_URL, PINNED_BLOCK)` contra o contrato ChatEVM (`0x3165ad...`) na Arbitrum Sepolia.

Quando `ARBITRUM_SEPOLIA_RPC_URL` não está definida, o teste de fork é ignorado automaticamente via `vm.skip(true)` para manter o CI determinístico e offline.

Para executar a auditoria M4 em um bloco fixado da Arbitrum Sepolia:

```bash
cd integrations/agievm-core
ARBITRUM_SEPOLIA_RPC_URL="https://sepolia-rollup.arbitrum.io/rpc" \
CHATEVM_PINNED_BLOCK="100000000" \
CHATEVM_MODEL_ADDRESS="0x3165ad..." \
CHATEVM_PROMPT="hello" \
forge test --match-contract M4ArbitrumSepoliaReplayTest -vv
```
