# Runbook de Reescrita de Histórico Git (`git filter-repo`)

Este documento registra a auditoria de referências fixadas por commit SHA e o procedimento coordenado para remover do histórico alcançável do repositório `rafael-arkhe/arkhe-chain` os **68 arquivos mortos** (16.500.618 bytes / 15,74 MiB) listados em [`ops/repo-hygiene/dead-paths-to-purge.txt`](../../ops/repo-hygiene/dead-paths-to-purge.txt).

## 1. Contexto e Impacto

- Os 68 arquivos efêmeros (incluindo os dois índices binários Git de 7,31 MiB em `work/` e dois bundles em `releases/`) foram introduzidos no commit raiz `0ffbeccd4f31611260209c2aa3bc7a76ac2d9f17` (`2026-10-30`) e complementados em `dec04affbb574d1deed82de96a8549071a41fd9e`.
- A remoção via `git filter-repo --invert-paths` reescreve **todos os commit SHAs** do repositório a partir do commit raiz.
- **Pré-requisito obrigatório:** aprovação de mantenedores e janela agendada de congelamento de merges (*merge freeze*) antes de qualquer `git push --force`.
- **Preservação obrigatória:** os três crates ativos do workspace em `work/` (`work/arkhe-twin`, `work/arkhe-work` e `work/arkhe-work-channels`) e todos os demais arquivos ativos em `work/` **não** constam em `ops/repo-hygiene/dead-paths-to-purge.txt` e permanecem intactos.

## 2. Auditoria de Referências Fixadas por Commit SHA

Antes da janela de reescrita, todas as referências fixadas a commit SHAs de `rafael-arkhe/arkhe-chain` foram auditadas no repositório interno e nos quatro repositórios irmãos:

### 2.1 Repositórios externos (dependências Cargo e workflows)

| Repositório | Arquivo | Commit SHA(s) fixado(s) |
| --- | --- | --- |
| `rafael-arkhe/arkhe` | `.github/workflows/architecture-registry-guard.yml` | `e4821b8fe222c150020fc233e4683c227540e73f` |
| `rafael-arkhe/arkhe` | `verification/arkhe-proof-release/cognition/arkhe-cognition-sdk/Cargo.toml` | `2cd2b22e0b542139da693bc4baf18cf465951ab1` |
| `rafael-arkhe/arkhe` | `verification/arkhe-proof-release/host-dispatch/Cargo.toml` | `2cd2b22e0b542139da693bc4baf18cf465951ab1` |
| `rafael-arkhe/arkhe` | `verification/arkhe-proof-release/integration/auth-md/Cargo.toml` | `2cd2b22e0b542139da693bc4baf18cf465951ab1` |
| `rafael-arkhe/arkhe` | `verification/arkhe-proof-release/verification/crates/arkhe-policy-verify-wasm/Cargo.toml` | `600cf73b4923451868bf964cc8624b5e0747c55c` |
| `rafael-arkhe/arkhe` | `verification/arkhe-proof-release/Cargo.lock` | `2cd2b22e0b542139da693bc4baf18cf465951ab1`, `600cf73b4923451868bf964cc8624b5e0747c55c` |
| `rafael-arkhe/arkhe-os` | `Cargo.toml` | `7623b034ced26f5d6f2ee1d8a5a85e565b51cbc2`, `7e7bd10cf9052acaa17bca9fcac039c250f9e66f`, `a2d594136f80ee9dc187e20aacb3eb8a61740a3a` |
| `rafael-arkhe/arkhe-os` | `crates/arkhe-os-wormgraph/Cargo.toml` | `df9ca646c9c6cdf0c76fc503962cade19ad17711` |
| `rafael-arkhe/arkhe-os` | `Cargo.lock` | `7623b034ced26f5d6f2ee1d8a5a85e565b51cbc2`, `7e7bd10cf9052acaa17bca9fcac039c250f9e66f`, `df9ca646c9c6cdf0c76fc503962cade19ad17711` |
| `rafael-arkhe/arkhe-solana` | `crates/arkhe-provenance-mcp/Cargo.toml`, `Cargo.lock` | `7623b034ced26f5d6f2ee1d8a5a85e565b51cbc2` |
| `rafael-arkhe/quadratic-agi` | `arkhe-jules/Cargo.toml`, `arkhe-jules/Cargo.lock` | `7e7bd10cf9052acaa17bca9fcac039c250f9e66f`, `a2d594136f80ee9dc187e20aacb3eb8a61740a3a` |
| `rafael-arkhe/quadratic-agi` | `arkhe/Cargo.toml`, `arkhe/Cargo.lock` | `ec690651ded16889fccaf695d208d029caf635e6` |
| `rafael-arkhe/quadratic-agi` | `packages/arkhe-attestation/Cargo.toml`, `packages/arkhe-attestation/Cargo.lock` | `5ff0c474e7779d080bedf7e093ce04654840a993`, `2e91f4a40e07c8da1ab157f695b07cecd112985b` |

### 2.2 Documentação interna (`rafael-arkhe/arkhe-chain`)

| Arquivo | Commit SHA referenciado |
| --- | --- |
| `docs/audits/delegated-52d508d/README.md` | `52d508d6ee971f812a0a7aee3e1e1a2b6a8efb8f` |
| `docs/audits/recovery-ebbecaa/README.md` | `ebbecaa4cbf83641837526c85d89a8d874d90fab` |
| `docs/homologacao.md`, `docs/en/protocol/homologacao.md`, `kernel/arkhe-chain/docs/homologacao.md` | `076c9459a8f60117a3883a45b020312598c49009` |

## 3. Procedimento na Janela de Congelamento

1. **Anunciar o congelamento de merges** em `rafael-arkhe/arkhe-chain` e realizar backup espelhado antes da reescrita:

```bash
git clone --mirror https://github.com/rafael-arkhe/arkhe-chain.git arkhe-chain-backup.git
```

2. **Executar `git filter-repo` em um clone limpo** usando exatamente o manifesto de 68 caminhos:

```bash
git clone --no-local arkhe-chain-backup.git arkhe-chain-rewrite
cd arkhe-chain-rewrite
cp /caminho/para/ops/repo-hygiene/dead-paths-to-purge.txt /tmp/dead-paths-to-purge.txt
git filter-repo --invert-paths --paths-from-file /tmp/dead-paths-to-purge.txt
```

3. **Guardar o mapa de commits (`.git/filter-repo/commit-map`)** gerado pelo `git filter-repo` para atualizar todos os SHAs listados na Seção 2 em `arkhe`, `arkhe-os`, `arkhe-solana`, `quadratic-agi` e na documentação interna.

4. **Expirar reflogs, compactar objetos e validar antes do push:**

```bash
git reflog expire --expire=now --all
git gc --prune=now --aggressive
git count-objects -vH

# Confirmar ausência total dos 68 caminhos na árvore de trabalho e no histórico
xargs -a /tmp/dead-paths-to-purge.txt git ls-files --
xargs -a /tmp/dead-paths-to-purge.txt git log --all --oneline --

# Confirmar integridade da higiene e dos três crates ativos em work/
python3 tools/scripts/check_repo_hygiene.py
cargo test --locked -p arkhe-twin -p arkhe-work -p arkhe-work-channels
```

5. **Publicar os branches reescritos** (após liberar temporariamente a proteção contra force-push em `main` na janela aprovada):

```bash
git remote add origin https://github.com/rafael-arkhe/arkhe-chain.git
git push --force --all origin
git push --force --tags origin
```

6. **Migrar referências downstream e encerrar o congelamento:**
   - Aplicar os novos SHAs mapeados em `.git/filter-repo/commit-map` nos arquivos listados na Seção 2 e regenerar `Cargo.lock` onde aplicável.
   - Reativar a proteção de branch em `main`.
   - Notificar contribuidores para fazer novo clone ou `git fetch origin && git reset --hard origin/main` / `rebase` de PRs abertos.
