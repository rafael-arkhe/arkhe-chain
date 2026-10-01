# Releases e Packages no Arkhe OS

Este documento descreve o procedimento operacional para criar, publicar e automatizar Releases no GitHub e Pacotes nos registries para o **Arkhe OS**.

---

## 1. Doutrina e Diferença Fundamental

| Conceito | **Releases (GitHub)** | **Packages (Registries / crates.io / GHCR)** |
| :--- | :--- | :--- |
| **O que é** | Registo de versão do repositório no GitHub | Canal de distribuição instalável/consumível |
| **Base** | Git tags (`v0.1.0`) | Registries (crates.io, GHCR, npm) |
| **Conteúdo** | Release notes + binários do workspace (`arkhe-os`, `arkhe-mcp`) | Crates executáveis e bibliotecas consumíveis como dependências |
| **Consumido por** | Download manual ou via `gh release download` | `cargo add <crate>`, `docker pull ghcr.io/...` |
| **Falsificador** | `gh release view v0.1.0` devolve JSON válido | `cargo search <crate>` / `cargo add` funciona em projeto limpo |

> **Regra Prática:** Releases é o **registo canónico** da versão no GitHub; Packages é o **canal de instalação** dessa versão para outros projetos.

---

## 2. Criar o Primeiro Release (Passo a Passo)

O primeiro release valida o canal manualmente antes de ativar automações completas.

### Opção A: GitHub CLI (`gh`)
```bash
# 1. Criar tag e release com notas geradas
gh release create v0.1.0 \
  --title "v0.1.0 — Release Inicial Arkhe OS" \
  --notes "Release inicial do Arkhe OS e Servidor MCP de IA" \
  --target main

# 2. Anexar binários de release compilados
gh release upload v0.1.0 ./target/release/arkhe-os ./target/release/arkhe-mcp
```

### Opção B: Git Tag + Interface GitHub
```bash
git tag -a v0.1.0 -m "Release v0.1.0 — Arkhe OS"
git push origin v0.1.0
```
Em seguida, aceder a **Releases -> Draft a new release** no GitHub e selecionar a tag `v0.1.0`.

---

## 3. Publicar Pacotes no crates.io

Para crates Rust do workspace, a ordem de publicação deve respeitar a árvore de dependências internas:

```bash
# 1. Dry run para verificar integridade antes de publicar
cargo publish --dry-run -p arkhe-crypto-sharing

# 2. Publicar crates em ordem de dependência
cargo publish -p arkhe-crypto-sharing
cargo publish -p arkhe-logos-blend
cargo publish -p arkhe-ipv7
cargo publish -p arkhe-ai-context
cargo publish -p arkhe-ai-routing
cargo publish -p arkhe-ai-verify
cargo publish -p arkhe-ai-core
cargo publish -p arkhe-ai-mcp
cargo publish -p arkhe-os-core
```

---

## 4. Automação de Workflows GitHub Actions

O Arkhe OS utiliza workflows dedicados em `.github/workflows/`:

1. **`.github/workflows/release.yml`**:
   - **Disparo**: `push` de tags `v*` (ex: `v0.1.0`).
   - **Ação**: Compila os binários de release em Rust (`cargo build --release --workspace`) e cria o GitHub Release anexando os artefatos `arkhe-os` e `arkhe-mcp`.

2. **`.github/workflows/publish.yml`**:
   - **Disparo**: Evento de release publicado (`release: [published]`).
   - **Ação**: Executa validação `dry-run` e publica as crates no crates.io utilizando o secret `CRATES_IO_TOKEN`.

3. **Categorização de Notas em `.github/release.yml`**:
   - Categoriza automaticamente alterações em Novidades, Correções, Segurança, Documentação e Manutenção com base em labels das Pull Requests.

---

## 5. Tabela de Falsificadores do Processo de Release

| Etapa | Falsificador Executável | Critério de Sucesso |
| :--- | :--- | :--- |
| **Tag Git** | `git tag -l v0.1.0` | Retorna a tag `v0.1.0` |
| **Release GitHub** | `gh release view v0.1.0` | Retorna o JSON do release sem erro |
| **Binários Anexados** | `gh release download v0.1.0 -p arkhe-os` | Descarrega o binário com sucesso |
| **Crate Publicada** | `cargo search arkhe-ai-context` | Encontra a crate no registry |
| **Build Integridade** | `cargo check --workspace` | Código compila sem avisos/erros |
