# Registro de reorganização

- `moves.json`: promoveu a raiz do ambiente e atribuiu os 13 pacotes originais a camadas.
- `additional-moves.json`: arquivou definições de workspace substituídas e posicionou adaptadores.
- `operational-moves.json`: preservou CI obsoleto, exemplos de credenciais/compose SQL e SQL operacional legado.

As mudanças de diretório utilizaram caminhos absolutos verificados dentro deste workspace. Os dados
PostgreSQL existentes e as credenciais geradas foram mantidos. Os manifestos/locks originais do workspace
Cargo, snapshots de lock do Node, definições de workflow e manifestos de origem são preservados em
`archive/workspace-manifests`; árvores históricas P0/Fase A permanecem snapshots de origem em vez de
implementações concorrentes ativas.

A autoridade atual é o workspace Cargo/pnpm na raiz e `config/architecture.json`.
`python scripts/check_architecture.py` valida layout/contratos; identidades de origem
são atualizadas e verificadas com `python scripts/source_manifest.py --write`.
Os manifestos de origem excluem saídas de build geradas, caches e credenciais locais.
