# Arkhe Solana Agent Firewall — Infraestrutura Integrada (`#4 Security for the Agentic Age`)

Stack integrada full-stack para governança, contenção pré-assinatura, proteção atômica on-chain (`ArkheSwapGuardV1`) e reconciliação pós-execução (Evidências 1–3) de swaps Solana propostos por agentes via API 0x.

## Arquitetura em 4 camadas

1. **Firewall Pré-Assinatura + Gateway HTTP (`arkhe-solana-swap-gateway`, 20 rotas, SQLite WAL + MMR)**
   - Verifica RFC 9421 Ed25519 da 0x + anti-replay durável gravado somente após autenticação criptográfica.
   - Decodifica `MessageV0`, verifica atestações Ed25519 de ALTs (com quórum multi-RPC `--solana-rpc-url` + `--alt-quorum-min`), inspeciona o cabeçalho do Settler 0x (`Sett1erwx2...`) e exige bracket atômico `ArkheSwapGuardV1` (`POST /v1/solana/swap/wrap-with-guard`) para liberar `ELEGÍVEL` em rotas com CPIs externos.
   - Emite autorizações de uso único consumidas atrás do contrato extensível `IsolatedSigningSink` (`DryRunSigningSink` padrão: `realSignaturesProduced == 0`, `broadcastCalls == 0`).
2. **Firewall Atômico On-Chain (`ArkheSwapGuardV1`)**
   - Lógica determinística testada em `verification/crates/arkhe-verify-core/src/swap_guard_program.rs`.
   - Crate SBF pronta para compilação Solana (`cargo build-sbf`) em `ops/solana-swap-firewall/programs/arkhe-swap-guard/`.
   - Reverte atomicamente toda a transação na VM da Solana se o débito real de entrada, débito total em SOL ou crédito líquido de saída violarem os limites da política.
3. **Monitoramento Contínuo & Reconciliação Automática (Evidência #3)**
   - Worker durável em background (`pending_reconciliations` em SQLite WAL + `POST /v1/solana/swap/receipts/{id}/track-tx`) que consulta `getTransaction` (`commitment: finalized`) na Solana RPC read-only e grava recibo assinado de reconciliação.
   - Telemetria Prometheus (`/v1/solana/swap/metrics`) + dashboard Grafana pré-provisionado.
4. **UI de Verificação Offline + Operacional (`apps/arkhe-intra` — `/verificar/solana-swap`)**
   - Módulo Rust/WASM (`public/verifier/arkhe_verify_wasm.js`) executando compilação `MessageV0`, avaliação de política e reconciliação on-chain 100% offline no navegador, mais proxy autenticado no servidor (`/api/solana-swap`).

## Execução rápida local (sem Docker)

```powershell
# Smoke test completo em loopback (valida política, sobe servidor, testa 401 e 5 endpoints)
.\ops\solana-swap-firewall\verify-stack.ps1

# Subir em modo shadow read-only contínuo (substitua pelos seus valores)
$env:ARKHE_SOLANA_SWAP_TOKEN = '<token-forte>'
$env:ZEROX_API_KEY = '<chave-0x-rotacionada>'
.\orchestration\arkhe-runtime\scripts\start-solana-swap-shadow.ps1 `
  -SolanaRpcUrl https://api.mainnet-beta.solana.com
```

## Execução containerizada (Docker Compose)

```powershell
cd ops\solana-swap-firewall
Copy-Item .env.example .env
# Preencha ARKHE_SOLANA_SWAP_TOKEN em .env e crie secrets/gateway-bearer.token com o mesmo token
mkdir secrets -Force
Set-Content -NoNewline secrets\gateway-bearer.token '<mesmo-token-do-env>'
docker compose up --build -d
```

Portas vinculadas exclusivamente em `127.0.0.1`:
- Gateway HTTP: `http://127.0.0.1:8090` (`/v1/solana/swap/openapi.json`)
- UI `arkhe-intra`: `http://127.0.0.1:3003/verificar/solana-swap`
- Prometheus: `http://127.0.0.1:9090`
- Grafana: `http://127.0.0.1:3004`
