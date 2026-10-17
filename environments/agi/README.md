# Arkhe Environment

Monorepo do ambiente Arkhe: kernel, cognição, governança, evidência persistente,
verificação, aplicações e adapters seguem uma arquitetura comum na raiz.

| Pasta | Responsabilidade |
|---|---|
| `kernel/` | Identidade canônica, contratos e ContainmentGate |
| `cognition/` | Módulos substituíveis que produzem WER, sem autoridade de escrita |
| `governance/`, `work/` | Resolução de política, pedidos e dados privados |
| `evidence/`, `orchestration/` | WormGraph, memória e runtime HTTP |
| `storage/sql/` | Única sequência de migrações PostgreSQL, RLS e append-only |
| `verification/` | Verificador puro, CLI, WASM e golden vectors de artefatos |
| `integrations/` | MCP de verificação, health scaffold e ponte Cosign |
| `apps/` | Interfaces preflight e laboratório melódico |
| `plugins/paybox/` | Pacote isolado, com contrato e lockfile próprios preservados |
| `specs/`, `docs/`, `design/` | Especificações, decisões e referências visuais |
| `archive/` | Snapshots P0/Phase A e manifests antigos, fora do build ativo |

[Arquitetura e limites](docs/ARCHITECTURE.md) · [Estado verificado](docs/STATUS.md) ·
[Registro de componentes](config/architecture.json) · [Mapa da reorganização](docs/architecture/moves.json)

## Comandos a partir da raiz

```powershell
python scripts/check_architecture.py
cargo check --workspace --locked
cargo test --workspace --locked
pnpm install --frozen-lockfile
pnpm build:apps
pnpm verify:wasm
pnpm build:adapters
pnpm test:adapters
python scripts/live_runtime.py up
```

O runtime usa a VM Podman `arkhe-runtime`. Para Docker, acrescente `--engine docker`.
O provisionamento executa os gates antes de publicar a API local e conserva o
volume PostgreSQL existente. [Operação e autenticação](docs/LIVE-RUNTIME.md).

Há um Cargo.lock e um pnpm-lock.yaml para o código ativo. O Paybox preserva o
seu pacote congelado e toolchain própria; não é absorvido pelo workspace Node.
Aplicações são superfícies independentes e adapters não recebem autoridade do
kernel. A política de desenvolvimento do runtime rejeita ações protegidas.
