# Fronteira Documental da Camada `arkhe-os` (`docs/os/`)

Documenta a integração e o isolamento de licenciamento entre o monorepo permissivo `rafael-arkhe/arkhe-chain` (`Apache-2.0 OR MIT`) e o submódulo de sistema operacional [`os/`](../../os/) (`rafael-arkhe/arkhe-os`, sob licença `AGPL-3.0-only`).

## Regras de Fronteira ([`LICENSING.md`](../../LICENSING.md))

1. O submódulo `os/` permanece configurado com `update = none` em [`.gitmodules`](../../.gitmodules) para garantir que builds padrão do núcleo permissivo nunca dependam transitivamente de código `AGPL-3.0-only`.
2. Para inicializar deliberadamente a árvore `os/` em auditorias cross-layer, utilize `python3 scripts/bootstrap_local_dirs.py --init-submodules --include-agpl-os`.
