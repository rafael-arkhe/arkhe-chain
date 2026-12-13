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
  - `src/SafetyPlaneStub.sol`: stub explícito do Stage 0 (`IS_STAGE0_STUB = true`), aprovando por padrão com controles restritos ao `deployer` para simular vetos (`REJECTED_SAFETY_PLANE`).
  - `src/ModelRegistry.sol`: registro imutável (sem proxy) com `resolve(bytes32)` e `setModel(bytes32,address)` restrito ao `deployer`.
  - `src/ActionGate.sol`: impõe a ordem estrita `SafetyPlaneStub.isActionAllowed` → `ISignatureVerifier.verify` → verificação monotônica de nonce → `ModelRegistry.resolve(modelId)` → `IChatModel.chat(bytes)`, garantindo que nenhuma rejeição (`REJECTED_*`) invoque `IChatModel.chat()`, e emite `ReceiptAnchored` (S3) com `chatSeed` e `modelId`.
  - `test/ActionGate.t.sol`: suíte `forge-std` (`Test`, `vm.sign`, `expectEmit`, `expectCall`) com os 8 testes unitários obrigatórios e 5 testes fuzz cobrindo maleabilidade high-s (`REJECTED_INVALID_SIGNATURE`), `v` inválido, precedência de veto M1 (`safety plane -> gate -> execution`), resolução imutável no `ModelRegistry` e ancoragem de recibos.
- **Integração Arkhe–Juno 9 (`PinnedSkillRegistry` v1.2/v1.3 + `ActionGate._verifySkillPin`):**
  - `src/PinnedSkillRegistry.sol`: registro on-chain fail-closed de hashes SHA-256 de skills para ações `ActionType.TOOL_CALL`, com máquina de estados explícita (`SkillState { UNPINNED, PINNED, REVOKED }`) e separação estrita de papéis (`governance` e `relayer` imutáveis):
    - **`onlyGovernance`**: `pinSkill(dappName, skillHash, version)` (exige `state != PINNED`, revertendo com `ALREADY_PINNED` se já pinado; também permite restaurar um skill após revogação, limpando `reasonHash`, `revokedAt`, `emergency` e `emergencyRevokeDeadline`) e `revokeSkill(dappName, reasonHash)` (exige `state == PINNED`, revertendo com `NOT_PINNED` caso contrário, e emite `SkillRevoked(..., emergency = false)`).
    - **`onlyRelayer`**: `emergencyRevokeSkill(dappName, reasonHash)` atua exclusivamente como fallback fail-closed imediato caso a governança esteja indisponível (exige `state == PINNED`, marca `emergency = true`, registra `emergencyRevokeDeadline[dappKey] = block.timestamp + 48 hours` e emite `SkillRevoked(..., emergency = true)`).
  - O `skill-registry` do Juno é **permissionless** (sem permissão) e segue o modelo **primeiro publicador detém o nome** (*first-publisher owns the name*). Por essa razão de segurança, o `PinnedSkillRegistry` **não consulta o `skill-registry` do Juno em tempo de execução** — todo pin e toda revogação regular resultam exclusivamente de decisão de governança (DAO/multisig), nunca de descoberta automática pelo `relayer`.
  - Em `ActionGate._verifySkillPin`, para toda ação `ActionType.TOOL_CALL`, o portão invoca `pinnedSkillRegistry.verifySkill(dappName, skillHash)` (falhando fechado com `REJECTED_UNPINNED_SKILL` se o registro estiver ausente, sem código ou reverter) e rejeita com o código exato retornado sempre que diferente de `bytes32("APPROVED")`:
    1. **`REJECTED_UNPINNED_SKILL`**: `dappName` vazio ou `record.state == SkillState.UNPINNED`.
    2. **`REJECTED_REVOKED_SKILL`**: `record.state == SkillState.REVOKED` (revogação regular ou emergencial).
    3. **`REJECTED_SKILL_HASH_MISMATCH`**: `skillHash == bytes32(0)` ou `record.skillHash != skillHash`.
    4. **`APPROVED`**: skill pinado e hash SHA-256 idêntico; o `skillHash` é preservado no recibo emitido (`ActionReceiptAnchored` e `TypedGateResult`) para verificação externa independente. Ações diferentes de `TOOL_CALL` não são afetadas.
- **Exportação determinística de ABIs para `quadratic-agi`:**
  - `scripts/export_abis.py`: gera arquivos JSON versionados em `contracts/agievm/abi/` (`IChatModel.json`, `ActionGate.json` e `manifest.json`) a partir de `forge inspect`, evitando duplicação de código Solidity em `quadratic-agi` (`test_gate_path.py` e `verify_receipt.py`).
- **M4 (Harness fork em Arbitrum Sepolia):**
  - `test/fork/ChatEvmFork.t.sol`: executa `vm.createSelectFork(RPC_URL, PINNED_BLOCK)` contra o contrato ChatEVM (`0x3165ad...`) na Arbitrum Sepolia (`chainId = 421614`) para validar compatibilidade de `IChatModel.replay()`, com job agendado noturno e `workflow_dispatch` em `.github/workflows/agievm-contracts.yml`.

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

Para validar `IChatModel.replay()` contra o front door ChatEVM (`0x3165ad...`) em um bloco fixado na Arbitrum Sepolia:

```bash
cd contracts/agievm
RPC_URL="https://sepolia-rollup.arbitrum.io/rpc" \
PINNED_BLOCK=123456789 \
CHATEVM_ADDRESS="0x3165ad..." \
forge test -vv --match-path "test/fork/ChatEvmFork.t.sol"
```

- Quando `RPC_URL` não está definido (por exemplo, em PRs de forks sem secrets), `testFork_chatModelReplayOnArbitrumSepolia` é pulado com segurança via `vm.skip(true)`.
- Em CI, o job `agievm-m4-fork` executa apenas em `schedule` noturno e `workflow_dispatch` utilizando o secret `ARBITRUM_SEPOLIA_RPC_URL` e as variáveis/inputs `PINNED_BLOCK` e `CHATEVM_ADDRESS`.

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

Os hashes abaixo são calculados sobre o JSON canônico minificado do campo `abi` (`json.dumps(abi, separators=(",", ":"), sort_keys=True)` em UTF-8):

| Contrato / Interface | `keccak256` | `SHA-256` |
| --- | --- | --- |
| `IChatModel` | `0xd74ac2b444044f882e7ab7fa45377d3f886cad0979f7ccef78c3bb8d881b0cce` | `e636aa577d69f609349a613dbac637f0a80c5e7f5adb7c4d29007d5d2f31868b` |
| `MockChatModel` | `0x8b6734917d45a371cfacdc005f7bc32edad58987c39340b261857674f0e4558a` | `aff0a6d1a7dccde398a8031d1b9d2230224622d83030359d5655814d6486a570` |
| `ISignatureVerifier` | `0x5b4417736d075fd56bc364fb8dc894b7182d41f1ff97a1bce1b6826559acdfef` | `dd29ee0a42bab4a7c7b658f3858561be49a55dec92a4cdf90f69fa29c7275701` |
| `ECDSAVerifier` | `0x4c6fc11d9e0148736ef3a1a0b7ab5f90a5000166cc57464c5701192e3848a9b8` | `36b190d2b7aaf7f2f68d54488f0bc9d24dd3afd00ed924f858a322dd29793174` |
| `SafetyPlaneStub` | `0x653ba5ab8c0b0e746b48c600eb7d8a879bfb947e8390c5e83af403eda0234a9f` | `3993dd25d974dab1d7773e791900074a4f7f1e7522b997969a6192022b2e512b` |
| `ModelRegistry` | `0x4b7dedf1fea69575f6acca003d3f67beb9b95dabcabd592e74ce97e283cdf8f4` | `9c7c72b5bbe24c1a962d408305bf683a878b634d4c8f1111e3f34abf59f373a0` |
| `ActionGate` | `0xa55eb475f010d51ea19107f10282464c236a60d6e5c61b18081e2486457b99a7` | `de0c338a93109390b29455687ea90c33c373878ed56fcc48fb93e47f5f171ccf` |
