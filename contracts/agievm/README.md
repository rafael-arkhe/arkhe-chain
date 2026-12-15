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
- **Integração Arkhe–Juno (`PinnedSkillRegistry` + `ActionGate`):**
  - `src/PinnedSkillRegistry.sol`: registro on-chain fail-closed de skills aprovados por governança (`governance` imutável e `onlyGovernance` para `pinSkill`, `revokeSkill`, `cancelEmergencyRevoke` e `setRelayer`), com revogação emergencial por `onlyRelayer` (`emergencyRevokeSkill`) sujeita a timelock obrigatório de 48 horas (`172800` segundos) e verificação canônica `verifySkill(bytes32 skillId, bytes32 skillHash)`.
  - O `skill-registry` do Juno (`juno-1`, `codeId 5145`) é **permissionless** (sem permissão) e segue o modelo **primeiro publicador detém o nome** (*first-publisher owns the name*). Por essa razão de segurança, o `PinnedSkillRegistry` **não consulta o `skill-registry` do Juno em tempo de execução** — ele armazena exclusivamente pins e revogações aprovados por governança (ou revogações emergenciais do `relayer` após o timelock de 48 horas).
  - Em `ActionGate`, `executeAction(..., skillId, skillHash)` e `executeTypedAction` vinculam `skillId`/`skillHash` ao digest assinado e executam `verifySkill` em modo fail-closed antes de mutar `lastNonce` ou invocar `IChatModel.chat`:
    1. Skill ausente, registro não configurado, EOA sem código ou reversão → **`REJECTED_UNPINNED_SKILL`**.
    2. Skill revogado por governança ou revogação emergencial com timelock de 48 horas atingido → **`REJECTED_REVOKED_SKILL`**.
    3. Skill pinado com hash divergente → **`REJECTED_SKILL_HASH_MISMATCH`**.
- **Exportação determinística de ABIs para `quadratic-agi`:**
  - `scripts/export_abis.py`: gera arquivos JSON versionados em `contracts/agievm/abi/` (`IChatModel.json`, `ActionGate.json`, `SafetyPlane.json`, `AgiN1GateFacade.json`, `AegisPolicyRegistry.json`, `ModelRegistry.json`, `WavsSgxTeeVerifier.json` e `manifest.json`) a partir de `forge inspect`, além de sincronizar e validar a tabela de hashes ABI em `contracts/agievm/README.md`, evitando duplicação de código Solidity em `quadratic-agi` (`test_gate_path.py` e `verify_receipt.py`).
- **M4 (Harness fork em Arbitrum Sepolia):**
  - `test/fork/ChatEvmFork.t.sol`: executa `vm.createSelectFork(RPC_URL, PINNED_BLOCK)` em modo fail-closed contra o contrato ChatEVM (`0x3165ad...`) na Arbitrum Sepolia (`chainId = 421614`) para validar compatibilidade direta de `IChatModel.replay()`, execução ponta a ponta do `ActionGate` com verificação de `ReceiptAnchored` + `replay()` e fachada `AgiN1GateFacade`, com job agendado noturno e `workflow_dispatch` em `.github/workflows/agievm-contracts.yml`.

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

Para validar `IChatModel.replay()`, o fluxo ponta a ponta do `ActionGate` (`executeAction` → `ReceiptAnchored` → `IChatModel.replay()`) e a fachada `AgiN1GateFacade` contra o front door ChatEVM (`0x3165ad...`) em um bloco fixado na Arbitrum Sepolia:

```bash
cd contracts/agievm
RPC_URL="https://sepolia-rollup.arbitrum.io/rpc" \
PINNED_BLOCK=123456789 \
CHATEVM_ADDRESS="0x3165ad..." \
forge test -vv --match-path "test/fork/ChatEvmFork.t.sol"
```

- **Execução fail-closed (sem `vm.skip`):** `_selectPinnedArbitrumSepoliaFork()` impõe verificações `require()` obrigatórias para `RPC_URL`, `PINNED_BLOCK > 0` e `CHATEVM_ADDRESS != address(0)`. Se qualquer variável estiver ausente ou inválida, os testes fork falham de forma explícita em vez de pular silenciosamente.
- **Separação em CI:** em pull requests, o job `agievm-foundry` executa `forge test -vv --no-match-path "test/fork/*"` para isolar a suíte unitária/fuzz dos testes fork.
- **Configuração no GitHub Actions (`agievm-m4-fork`):** o job `agievm-m4-fork` em `.github/workflows/agievm-contracts.yml` executa em `schedule` noturno e `workflow_dispatch` e exige:
  - Secret de repositório: `ARBITRUM_SEPOLIA_RPC_URL` (mapeado para `RPC_URL`);
  - Variáveis de repositório: `AGIEVM_M4_PINNED_BLOCK` (mapeada para `PINNED_BLOCK`) e `AGIEVM_M4_CHATEVM_ADDRESS` (mapeada para `CHATEVM_ADDRESS`), podendo ser sobrescritas pelos inputs `pinned_block` e `chatevm_address` em execuções manuais via `workflow_dispatch`.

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

Os hashes abaixo correspondem aos 13 contratos exportados em `contracts/agievm/abi/manifest.json` (`abi_sha256` calculado sobre `json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8 e `file_sha256` sobre o arquivo JSON versionado). Esta tabela é mantida e validada automaticamente por `python3 contracts/agievm/scripts/export_abis.py`:

<!-- BEGIN:AGIEVM_ABI_HASHES -->
| Contrato / Interface | Arquivo ABI | `abi_sha256` | `file_sha256` |
| --- | --- | --- | --- |
| `ActionGate` | `ActionGate.json` | `e479b494d1c68f6f0eb6cbdf8ac69a33c02a3abd62db4d64cdebc16f31e30444` | `f00ef65e1871ebf56bcba5164317a3ec976a6619cf7032bb7dd286c97cc512a9` |
| `AegisPolicyRegistry` | `AegisPolicyRegistry.json` | `183ef67827d8c6399f1f5679e9d006a0c6fa6d1fb2c611058dda359c84fbcece` | `45a83519d17d435271643f3276d3d106967c52fbd50da5b4fadf7983c6ac7cf1` |
| `AgiN1GateFacade` | `AgiN1GateFacade.json` | `89c4e675576d1c4bf65ad64ccc152f9314ce2f353c14ff27f597937f5850f18d` | `0b38107f3cddba2c1793b25f6632b9f903e9aa1d68f6e63d744b31065ff8226c` |
| `Bls12381VerifierAdapter` | `Bls12381VerifierAdapter.json` | `74c47fbd8359a72acde753f6c977b57616658e44e092f221ea00990e9f2f14d8` | `ba363d4162baa39ba48816971f7d182fd2b40081288655dbd188a0e690a12e0a` |
| `Bn254Groth16Adapter` | `Bn254Groth16Adapter.json` | `e937322e9c66dfd8a9dd1d86b80c933ca4d8a507aee1cbdf29ad8aa05a841c55` | `1640ac86350a334a8ddd3a4c3054c4343e857a2d3b09376e2bc8ca3e30915b35` |
| `IChatModel` | `IChatModel.json` | `e636aa577d69f609349a613dbac637f0a80c5e7f5adb7c4d29007d5d2f31868b` | `8d59ebae1cd479711fc480bdd07cda1533f078a2584f814c4fff8159f202e30b` |
| `MetacognitiveGate` | `MetacognitiveGate.json` | `41e7b805db944f20594110bc6b4f250361239ce0f82f89887d06450daa752d3b` | `15e624c587f5842b526ef2773761c39053fb897cf4d58512bb64a5c0a95d7774` |
| `ModelRegistry` | `ModelRegistry.json` | `21d07530a587217cb182cd198fd9abeadb15f41e1fbcc9c867771b67182eaafc` | `ff8023d84743ef63d578e2014afc6cbf19088c300384999b37bb73698654594a` |
| `PqStarkVerifierAdapter` | `PqStarkVerifierAdapter.json` | `0a3097d7eaf1b0d5d9a7f112848274e7bd550bbaa30490d324781da404e43912` | `9df342b9132cff02b5bfbaa76bddfcb7c6bc7d620c70649871415b4b64481202` |
| `ProofSchemeRouter` | `ProofSchemeRouter.json` | `1411c675b37b7e00c1bf35d003cec4896973a376e363e69c8eb87acbde3e2b2f` | `a0b0eadc4b43c15aeaf60d06fddb5d4ea1902260ac5065a32241fb942d37bc8d` |
| `SafetyPlane` | `SafetyPlane.json` | `208965523dce2de3507b034daaaf49dfff2425c815e1029cc2acede4003ce8b2` | `51267fbbc72746094066c19b5fa1d04f547e580db96db632b5731a0c9b068b66` |
| `Uni7BridgeReceiver` | `Uni7BridgeReceiver.json` | `a3fb75bba8fc4c1ae2a7d045e07a202065b6c62b18e1ff017c075456a560f5ce` | `7ad077b1602b66cce581c2d4c611af22993cd967259b69aa7466207f21503a7f` |
| `WavsSgxTeeVerifier` | `WavsSgxTeeVerifier.json` | `4574e20694e5cea9779687e0db4fa9cbbe72c3a48888e2d23a7998a8541927a4` | `0e8d07e08e8af02db4f0af0efb0c210c76c6a42276b349baeb262ba7a3d19d27` |
<!-- END:AGIEVM_ABI_HASHES -->
