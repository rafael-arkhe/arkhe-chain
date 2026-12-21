# AGIEVM Stage 0 — Workspace Foundry (M0 + M1 + ABI + Fork M4)

Subárvore Foundry isolada do **Stage 0** do `AGIEVM` em `rafael-arkhe/arkhe-chain`, totalmente independente do workspace Rust `arkhe-core` e dos contratos legados na raiz (`contracts/ArkheValidityBridge.sol` e `contracts/Groth16Verifier.sol`).

## Escopo Implementado

- **M0 (Subárvore Foundry isolada + submódulos Git fixados + CI):**
  - Projeto Foundry autocontido em `contracts/agievm/` (`solc = "0.8.28"`, `evm_version = "cancun"`, `via_ir = true`), com submódulos Git fixados por commit SHA em `.gitmodules`:
    - `contracts/agievm/lib/openzeppelin-contracts` → `v5.3.0` (`e4f70216d759d8e6a64144a9e1f7bbeed78e7079`)
    - `contracts/agievm/lib/forge-std` → `v1.9.7` (`77041d2ce690e692d6e03cc812b57d1ddaa4d505`)
  - Workflow dedicado de CI em `.github/workflows/agievm-contracts.yml` com `submodules: recursive`, executando `forge build --force`, `forge test -vv` e verificação de drift de ABIs em todo PR.
- **M1 (Contratos, interfaces e suíte unitária + fuzz em `forge-std`):**
  - `src/IChatModel.sol`: assinatura exata do whitepaper ChatEVM (`Answer{read, reply, seed}`, `chat(bytes)`, `replay(bytes,bytes32)`, `card()`).
  - `src/MockChatModel.sol`: implementação determinística de `IChatModel` para testes e ambiente local.
  - `src/ISignatureVerifier.sol`: interface desacoplada `verify(bytes32,bytes,bytes,bytes32)`.
  - `src/ECDSAVerifier.sol`: implementa `ISignatureVerifier` com OpenZeppelin `ECDSA.tryRecover` (exigindo `s` na metade inferior e `v ∈ {27, 28}`, nunca `ecrecover` direto) e rejeição prévia de esquemas não suportados (como `ED25519`) com `REJECTED_UNSUPPORTED_SIGNATURE_SCHEME`.
  - `src/SafetyPlane.sol`: plano de segurança real em produção (integrado ao `AegisPolicyRegistry`, com veto assinado irreversível `SAFETY_VETO`, disjuntor, limites de janela e supervisão de vivacidade Juno `x/clock` v2). O dublê de teste (*test double*) do Stage 0 permanece isolado em `test/mocks/SafetyPlaneStub.sol`.
  - `src/ModelRegistry.sol`: registro imutável (sem proxy) com `resolve(bytes32)` e `setModel(bytes32,address)` restrito ao `deployer`.
  - `src/ActionGate.sol`: impõe a ordem estrita `SafetyPlane.evaluateAction` → verificação de assinatura (`ISignatureVerifier.verify`) → verificação monotônica de nonce → `ModelRegistry.resolve(modelId)` → `IChatModel.chat(bytes)`, garantindo que nenhuma rejeição (`REJECTED_*`) invoque `IChatModel.chat()`, e emite `ReceiptAnchored` (S3) com `chatSeed` e `modelId`.
  - `test/ActionGate.t.sol`: suíte `forge-std` (`Test`, `vm.sign`, `expectEmit`, `expectCall`) com os 8 testes unitários obrigatórios e 5 testes fuzz cobrindo maleabilidade high-s (`REJECTED_INVALID_SIGNATURE`), `v` inválido, precedência de veto M1 (`safety plane -> gate -> execution`), resolução imutável no `ModelRegistry` e ancoragem de recibos.
- **Integração Arkhe–Juno (`AegisPolicyRegistry` + `ActionGate`):**
  - `src/AegisPolicyRegistry.sol`: consolida o registro on-chain fail-closed de skills aprovados por governança (`governance` configurado por `setGovernance` e `onlyGovernance` para `pinSkill`, `revokeSkill`, `cancelEmergencyRevokeSkill` e `setRelayer`), com revogação emergencial por `onlyRelayer` (`emergencyRevokeSkill`) sujeita a timelock obrigatório de 48 horas (`172800` segundos) e verificação canônica `verifySkill(bytes32 skillId, bytes32 skillHash)`, validado em `test/PinnedSkillRegistry.t.sol`.
  - O `skill-registry` do Juno (`juno-1`, `codeId 5145`) é **permissionless** (sem permissão) e segue o modelo **primeiro publicador detém o nome** (*first-publisher owns the name*). Por essa razão de segurança, o `AegisPolicyRegistry` **não consulta o `skill-registry` do Juno em tempo de execução** — ele armazena exclusivamente pins e revogações aprovados por governança (ou revogações emergenciais do `relayer` após o timelock de 48 horas).
  - Em `ActionGate`, `executeRequestV2` (com `CAP_SKILL_PIN`) vincula `skillId`/`skillHash` ao digest assinado e executa `verifySkill` em modo fail-closed antes de mutar `lastNonce` ou invocar `IChatModel.chat`:
    1. Skill ausente, registro não configurado, EOA sem código ou reversão → **`REJECTED_UNPINNED_SKILL`**.
    2. Skill revogado por governança ou revogação emergencial com timelock de 48 horas atingido → **`REJECTED_REVOKED_SKILL`**.
    3. Skill pinado com hash divergente → **`REJECTED_SKILL_HASH_MISMATCH`**.
- **Exportação determinística de ABIs para `quadratic-agi`:**
  - `scripts/export_abis.py`: gera arquivos JSON versionados em `contracts/agievm/abi/` para os 15 contratos canônicos (`IChatModel.json`, `ActionGate.json`, `SafetyPlane.json`, `AgiN1GateFacade.json`, `AegisPolicyRegistry.json`, `ModelRegistry.json`, `WavsSgxTeeVerifier.json`, `Uni7BridgeReceiver.json`, `MetacognitiveGate.json`, `ProofSchemeRouter.json`, `Bn254Groth16Adapter.json`, `Bls12381VerifierAdapter.json`, `PqStarkVerifierAdapter.json`, `IOpenACVerifier.json`, `LeanIMTPlus.json` e `manifest.json`) a partir de `forge inspect`, além de sincronizar e validar a tabela de hashes ABI em `contracts/agievm/README.md` e o manifesto `contracts/agievm/m4-fork-config.json`, evitando duplicação de código Solidity em `quadratic-agi` (`test_gate_path.py` e `verify_receipt.py`).
- **M4 (Harness fork em Arbitrum Sepolia):**
  - `m4-fork-config.json`: manifesto canônico da Arbitrum Sepolia (`chain_id = 421614`, `pinned_block = 338031689`, `chatevm_address = 0x3165Ad535cFde975687fcB1999a7b6F8E9b1C6D0`) consumido por padrão pelos workflows M4 (`.github/workflows/agievm-contracts.yml` e `.github/workflows/agi-n1-stage0.yml`).
  - `test/fork/ChatEvmFork.t.sol`: executa `vm.createSelectFork(RPC_URL, PINNED_BLOCK)` em modo fail-closed contra o contrato ChatEVM (`0x3165Ad535cFde975687fcB1999a7b6F8E9b1C6D0`) na Arbitrum Sepolia (`chainId = 421614`) para validar compatibilidade direta de `IChatModel.replay()`, execução ponta a ponta do `ActionGate` com verificação de `ReceiptAnchored` + `replay()` e fachada `AgiN1GateFacade` com resolução no `ModelRegistry` e verificação de `IChatModel.replay()`, com job agendado noturno e `workflow_dispatch` em `.github/workflows/agievm-contracts.yml`.

## Inicialização de Submódulos, Compilação e Testes Locais

```bash
git submodule update --init --recursive contracts/agievm/lib/openzeppelin-contracts contracts/agievm/lib/forge-std
cd contracts/agievm
forge build --force
forge test -vv
```

## Exportação e Verificação de ABIs (Consumo em `quadratic-agi`)

Para regenerar os artefatos canônicos de ABI em `contracts/agievm/abi/`:

```bash
python3 contracts/agievm/scripts/export_abis.py
```

Para validar ausência de drift (mesma verificação executada em CI):

```bash
python3 contracts/agievm/scripts/export_abis.py --check
```

## Harness Fork M4 na Arbitrum Sepolia

Para validar `IChatModel.replay()`, o fluxo ponta a ponta do `ActionGate` (`executeAction` → `ReceiptAnchored` → `IChatModel.replay()`) e a fachada `AgiN1GateFacade` (incluindo `ModelRegistry.resolve` + `IChatModel.replay()`) contra o front door ChatEVM (`0x3165Ad535cFde975687fcB1999a7b6F8E9b1C6D0`) usando o bloco canônico definido em `contracts/agievm/m4-fork-config.json`:

```bash
cd contracts/agievm
RPC_URL="https://sepolia-rollup.arbitrum.io/rpc" \
PINNED_BLOCK=338031689 \
CHATEVM_ADDRESS="0x3165Ad535cFde975687fcB1999a7b6F8E9b1C6D0" \
forge test -vv --match-path "test/fork/ChatEvmFork.t.sol"
```

- **Execução fail-closed (sem `vm.skip`):** `_selectPinnedArbitrumSepoliaFork()` impõe verificações `require()` obrigatórias para `RPC_URL`, `PINNED_BLOCK > 0` e `CHATEVM_ADDRESS != address(0)`. Se qualquer variável estiver ausente ou inválida, os testes fork falham de forma explícita em vez de pular silenciosamente.
- **Separação em CI:** em pull requests, o job `agievm-foundry` executa `forge test -vv --no-match-path "test/fork/*"` para isolar a suíte unitária/fuzz dos testes fork.
- **Configuração no GitHub Actions (`agievm-m4-fork` e `agi-n1-m4-fork`):** os jobs `agievm-m4-fork` (`.github/workflows/agievm-contracts.yml`) e `agi-n1-m4-fork` (`.github/workflows/agi-n1-stage0.yml`) executam em `schedule` noturno e `workflow_dispatch`, lendo por padrão `pinned_block` e `chatevm_address` de `contracts/agievm/m4-fork-config.json` quando os inputs e variáveis de repositório estão vazios, e exigem:
  - Secret de repositório: `ARBITRUM_SEPOLIA_RPC_URL` (mapeado para `RPC_URL`);
  - Sobrescritas opcionais via variáveis de repositório (`AGIEVM_M4_PINNED_BLOCK`, `AGIEVM_M4_CHATEVM_ADDRESS`, `AGI_N1_M4_PINNED_BLOCK`) ou inputs `pinned_block` e `chatevm_address` em execuções manuais via `workflow_dispatch`.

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

O script `script/DeployLocal.s.sol` implanta os 8 contratos abaixo com o `SafetyPlane` real e âncoras WormGraph:

| Contrato | Endereço Local (Anvil) |
| --- | --- |
| `AegisPolicyRegistry` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| `SafetyPlane` | `0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0` |
| `ECDSAVerifier` | `0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9` |
| `ModelRegistry` | `0xa513E6E4b8f2a923D98304ec87F64353C4D5C853` |
| `MockChatModel` | `0x2279B7A0a67DB372996a5FaB50D91eAA73d2eBe6` |
| `ActionGate` | `0x610178dA211FEF7D417bC0e6FeD39F05609AD788` |
| `WormGraphReceiptAnchor` | `0xA51c1fc2f0D1a1b8494Ed1FE312d7C3a78Ed91C0` |
| `WormGraphCheckpointAnchor` | `0x9A676e781A523b5d0C0e43731313A708CB607508` |

## Hashes de ABI (`SHA-256`)

Os hashes abaixo correspondem aos 20 contratos exportados em `contracts/agievm/abi/manifest.json` (`abi_sha256` calculado sobre `json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8 e `file_sha256` sobre o arquivo JSON versionado). Esta tabela é mantida e validada automaticamente por `python3 contracts/agievm/scripts/export_abis.py`:

<!-- BEGIN:AGIEVM_ABI_HASHES -->
| Contrato / Interface | Arquivo ABI | `abi_sha256` | `file_sha256` |
| --- | --- | --- | --- |
| `ActionGate` | `ActionGate.json` | `9af4ae25e03b0d28308b3520f44e3a001af2980bbd063d6c42425b280749e48f` | `3a6c83d969d0e2305d740ffcadc09bdf4e443d143bba26c69b82865657ff7119` |
| `AegisPolicyRegistry` | `AegisPolicyRegistry.json` | `d7691853af2c78a2b8d7e2868e2c3d2015257015ac6e072e53eff868326dda58` | `4a3caa5fcb9c489022f53ed9378c5e504f89309cbe086b63fea996dfcff9d2e0` |
| `AgiN1GateFacade` | `AgiN1GateFacade.json` | `e183bd9e6b0726cf07a5f5f74dee14089bbf69f37fcae9eb5686774f07f15ea6` | `e055b8adcc1083b9beeabfe1645a0b6273b9b77ab63611b3a8d77d99e053c315` |
| `AutomataDcapQuoteAdapter` | `AutomataDcapQuoteAdapter.json` | `054544b6d3c0b0235be75591ec4ca12bd541da74df45a833119b5021234784ba` | `36faff83a2f832c0bdfd086952f2719d5c0b260f167202f28a7a5e573b0be20c` |
| `Bls12381VerifierAdapter` | `Bls12381VerifierAdapter.json` | `7e70f94f698e9d8d2a382e0b05bd416a4bde05df89cf915166e4133e0b92c73e` | `2fc35828b716760980f33c64f4ccc8de01602a07c101d30e184f15416c0596b8` |
| `Bn254Groth16Adapter` | `Bn254Groth16Adapter.json` | `e937322e9c66dfd8a9dd1d86b80c933ca4d8a507aee1cbdf29ad8aa05a841c55` | `1640ac86350a334a8ddd3a4c3054c4343e857a2d3b09376e2bc8ca3e30915b35` |
| `IChatModel` | `IChatModel.json` | `e636aa577d69f609349a613dbac637f0a80c5e7f5adb7c4d29007d5d2f31868b` | `8d59ebae1cd479711fc480bdd07cda1533f078a2584f814c4fff8159f202e30b` |
| `IOpenACVerifier` | `IOpenACVerifier.json` | `c513df7ed4e0c85e0bcbfabffda5055bc91c4bedae4fc63bfe868314ae0f30e7` | `278030e2c8888c955e77c434829f361d39cb3e5af0fd945dece04347182dfbec` |
| `ISeamS6` | `ISeamS6.json` | `bfd399f1c2b85f67690f1e00969796e3f15a7b53841f529674a0fd02fd2b0bf0` | `e8362f6622f912f5733fad228b6a2fdc49ada0bf830a86ef6fcab02973f7ce2f` |
| `ISeamS7` | `ISeamS7.json` | `054ab5375709858b829d7a49c8bef40d1cfe36de25330e1d596cae8e31f0fb83` | `5cec8c3a149c0a87796d9b0c9b4db915777f983541174d2219541ef8a37c4d1c` |
| `LeanIMTPlus` | `LeanIMTPlus.json` | `624f82fd3368bd46d685b9710bc9f4ef75fd1c7d6d6be6c7dea973b0139544ad` | `8512d792731e9a938cc2d7900a1133bc5c9f26ae807837d77871d530370f90fd` |
| `MetacognitiveGate` | `MetacognitiveGate.json` | `59609736a7573e81a81c999f65fca75552b6e6c77c15183ed6105a9be2b20711` | `967eb134f3c4aa1bbcc5eb39dabeb579fbc2bc15ae03cd4271044f3c984dea51` |
| `ModelRegistry` | `ModelRegistry.json` | `83277a6ac73600ccde66087c5ebf029cd8efc3b297b45b0f54418a34d0c0b78c` | `323d9bce654d1f36bd3117979e1c59af6421e0ccf629d12f0d054de4d993ccd7` |
| `PqStarkVerifierAdapter` | `PqStarkVerifierAdapter.json` | `1cf87a6cdf6705d213797492aed0b74c7374b2f07776075b53d35dd68a0525d7` | `a077f81e998b5cfba3c1c4f1b311b77ef65047f21daf6ae338d8264eff005610` |
| `ProofSchemeRouter` | `ProofSchemeRouter.json` | `d3133ee5a48dc1d126e62daf13161d71c0978119fd836834cb1ac7fef3030cb5` | `dcfc6f960c27d0061d35ee0647da28551a322207d360a949d901701a7b6f6c96` |
| `SafetyPlane` | `SafetyPlane.json` | `cdd5c2880153d186267ea21dbd66392317f1041ada288372914a6c1a700074b1` | `282699a92f6d2a128ff9c9080dce277cdc39a3a62d3232fc03046aaa72be54e5` |
| `SeamS6AxiomaticCore` | `SeamS6AxiomaticCore.json` | `52db74e301cf476dd04c0d1f96f22af5fcdc44f33007c1939e9680824efb5e48` | `7dadcd4eb0186d342836704bd125160fe50977c78dfda10e458e73dcde492120` |
| `SeamS7AuthorityVerifier` | `SeamS7AuthorityVerifier.json` | `f5fcff664a55100f781d54165eef58cb3c7ed0944c154849f1e2d4372639d944` | `0284eef5d8daaedde6c946687dfb88b08c5f5a38a1224322aff5971ab4e921d6` |
| `Uni7BridgeReceiver` | `Uni7BridgeReceiver.json` | `a3fb75bba8fc4c1ae2a7d045e07a202065b6c62b18e1ff017c075456a560f5ce` | `7ad077b1602b66cce581c2d4c611af22993cd967259b69aa7466207f21503a7f` |
| `WavsSgxTeeVerifier` | `WavsSgxTeeVerifier.json` | `63d48cbaf6ac63efc71627961a69a140f93fe1f58444a3a56aa81d2afeda4bd4` | `7c5443223a7d448358c397f9a08823b637f1b92416bf34279aa72a8e12e8bfa5` |
<!-- END:AGIEVM_ABI_HASHES -->

## Fluxo E2E AGIEVM

```mermaid
flowchart LR
    REQ[Proposta assinada + nonce] --> SP[SafetyPlane.evaluateAction]
    SP -->|Veto / disjuntor / TTL expirado| REJ1[SAFETY_VETO / REJECTED_CIRCUIT_BREAKER / REJECTED_INDETERMINATE]
    SP -->|Aprovado| SIG[ISignatureVerifier low-s + nonce monotônico]
    SIG -->|Inválido / replay| REJ2[REJECTED_INVALID_SIGNATURE / REJECTED_REPLAY_NONCE]
    SIG -->|Válido| MR[ModelRegistry.resolve + AegisPolicyRegistry.verifySkill]
    MR -->|Desconhecido / não pinado| REJ3[REJECTED_UNKNOWN_MODEL / REJECTED_UNPINNED_SKILL]
    MR -->|Resolvido| CHAT[IChatModel.chat + WormGraphReceiptAnchor]
    CHAT -->|ReceiptAnchored| REP[IChatModel.replay verificável]
```

