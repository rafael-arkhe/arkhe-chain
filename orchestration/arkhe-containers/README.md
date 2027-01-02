# `arkhe-containers` — Perfis de Isolamento Multi-Runtime (`orchestration/arkhe-containers`)

Implementa a camada declarativa `orchestration/arkhe-containers/` prevista em [`design.md`](../../design.md) §3 e o contrato anti-herança de [`config/implementation-backlog.json`](../../config/implementation-backlog.json) (`A01`).

## Garantias Fail-Closed

- **Proibição de herança cruzada (`A01`):** `gVisor`, `runwasi/WASM` e `Firecracker/TEE` nunca herdam observações 22/22 do perfil `Podman rootless crun`.
- **Sem lançamento de processos:** este crate não invoca `Command::new` e mantém `authority: false`.
