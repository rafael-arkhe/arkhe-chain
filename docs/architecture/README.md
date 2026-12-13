# Registro de reorganização

- `moves.json`: promoveu a raiz do ambiente e atribuiu os 13 pacotes originais a camadas.
- `additional-moves.json`: arquivou definições substituídas de workspace e posicionou adaptadores.
- `operational-moves.json`: preservou CI obsoleto, exemplos de credenciais SQL/Compose e SQL operacional legado.

As alterações de diretório usaram caminhos absolutos verificados dentro deste workspace. Dados
existentes do PostgreSQL e credenciais geradas foram mantidos. Manifestos/locks originais do
workspace Cargo, snapshots de lock do Node, definições de workflow e manifestos de origem são
preservados em `archive/workspace-manifests`; árvores históricas P0/Fase A permanecem snapshots
de código-fonte, e não implementações concorrentes ativas.

A autoridade atual é o workspace raiz Cargo/pnpm e `config/architecture.json`.
`python scripts/check_architecture.py` valida layout/contratos; identidades de origem são
atualizadas e verificadas com `python scripts/source_manifest.py --write`.
Manifestos de origem excluem saídas geradas de build, caches e credenciais locais.
