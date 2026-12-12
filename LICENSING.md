# Matriz de Licenciamento do Monorepo Unificado Arkhe

Este monorepo consolida os cinco repositórios históricos do ecossistema Arkhe (`arkhe-chain`, `arkhe`, `arkhe-os`, `arkhe-solana`, `quadratic-agi`) sob um único workspace Cargo (`Cargo.toml` e `Cargo.lock` na raiz), preservando de forma explícita as fronteiras de licença de cada camada:

| Camada / Diretório | Licença | Origem |
|---|---|---|
| `kernel/`, `governance/`, `verification/`, `evidence/`, `cognition/`, `orchestration/`, `storage/`, `work/`, `barrier/`, `state/`, `probes/`, `integration/`, `integrations/`, `apps/` | `Apache-2.0 OR MIT` (`workspace.package.license`) | `rafael-arkhe/arkhe-chain`, `rafael-arkhe/arkhe` (kernel `no_std`), `rafael-arkhe/quadratic-agi` (`arkhe-mmr`, invariantes `arkhe-core`) |
| `p2p/` | `Apache-2.0 OR MIT` (herdada do workspace, exceto onde indicado no manifesto do crate) | `rafael-arkhe/quadratic-agi/arkhe-agi-p2p` |
| `os/` | `AGPL-3.0-only` (declarada explicitamente em cada `os/crates/*/Cargo.toml`) | `rafael-arkhe/arkhe-os` |
| `solana/` | `AGPL-3.0-only` (declarada explicitamente em `solana/crates/arkhe-solana-billing/Cargo.toml` e `solana/LICENSE`) | `rafael-arkhe/arkhe-solana` |
| `formal/lean-llm-agi/` | `Apache-2.0 OR MIT` | `rafael-arkhe/arkhe/lean-llm-agi` |

## Regras de fronteira

- Crates permissivos (`Apache-2.0 OR MIT`) nas camadas `kernel/`, `governance/`, `verification/`, `evidence/`, `cognition/` e `orchestration/` **não** devem depender de crates `AGPL-3.0-only` em `os/` ou `solana/`.
- Crates `AGPL-3.0-only` em `os/` (como `os/crates/arkhe-os-wormgraph`) podem depender de crates permissivos do núcleo canônico (como `evidence/arkhe-wormgraph`), respeitando a compatibilidade de licenças.
- Para licenciamento comercial dos componentes `AGPL-3.0-only`, consulte o titular do copyright indicado em `os/LICENSE` e `solana/LICENSE`.
