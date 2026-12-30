# Changelog — Arkhe Chain

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/),
e este projeto adere ao [Versionamento Semântico](https://semver.org/lang/pt-BR/spec/v2.0.0.html).

---

## [Não publicado]

### Adicionado
- Arquivo `CHANGELOG.md` canônico em `pt-BR` na raiz do monorepo `arkhe-chain`.
- Promoção dos workflows de publicação (`arkhe-verify-release.yml` e `windows-release.yml`) para a guarda *fail-closed* de branch padrão (`allowed_branch: main`) e validação obrigatória de entrada em `CHANGELOG.md` (`require_changelog_entry: true`) via `reusable-release-publish.yml`.

---

## [arkhe-verify-v0.1.0-alpha.1] - Pré-lançamento inicial

### Adicionado
- Publicação inicial do verificador portátil `arkhe-verify` com verificação criptográfica offline, geração de `SHA256SUMS` e atestação SLSA de proveniência.
