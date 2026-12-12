# AGENTS.md

Diretrizes operacionais e política de idioma (`pt-BR`) para pessoas desenvolvedoras e agentes de código que contribuem neste repositório (`rafael-arkhe/arkhe-chain`).

## Política de Idioma (`pt-BR`)

Todo novo texto de interface, documentação (`README.md`, `docs/**`), comentários públicos e guias operacionais deve ser redigido em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico publicado em [`rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`](https://github.com/rafael-arkhe/arkhe/blob/main/docs/GLOSSARIO-PT-BR.md):

- Documentos `.html` devem declarar `<html lang="pt-BR">`.
- Termos e arquivos em português europeu (`pt-PT`, como `ficheiro`, `registo`, `artefacto`, `controlo`, `utilizador`) são bloqueados fora do baseline de dívida conhecida.
- Termos técnicos preservados em inglês (`SHA-256`, `WASM`, `MMR`, `trust root`, nomes de crates Rust, comandos CLI e identificadores de API) são mantidos no original conforme o glossário canônico.
- A dívida histórica conhecida é registrada em `.github/ptbr-hygiene-expected.txt`. Ao corrigir um arquivo listado, remova a linha correspondente do baseline.

## Verificação Local de Higiene `pt-BR`

Antes de abrir um pull request, execute na raiz do repositório:

```bash
python3 tools/scripts/check_ptbr_hygiene.py
```

Workflow de CI: job `ptbr-hygiene` em `.github/workflows/ci.yml`.

## Verificação em Camadas (`arkhe-chain-gate`)

Workflow de CI: `.github/workflows/arkhe-chain-gate.yml`.

### Portões Rápidos de Pull Request (bloqueantes)

Antes de abrir um pull request que altere `arkhe-chain`, execute os portões determinísticos rápidos (`c1-quick`, `c2-quick` e `c3-audit-bundle`):

```bash
cargo test --locked -p arkhe-chain --test c1_reorg -- --nocapture
cargo test --locked -p arkhe-chain --test c2_canonical_vote -- --nocapture
cargo test --locked -p arkhe-chain --test audit_bundle -- --nocapture
cargo test --locked -p arkhe-chain --test rekor_fixture -- --nocapture
```

### Suíte Completa Agendada / `main` (`chain-suite`)

A suíte completa em modelo de thread única (`chain-suite`) executa de forma estrita (sem `continue-on-error`) em `push` para `main`, `schedule` noturno e `workflow_dispatch`, preservando o log `arkhe-chain-gate.log`:

```bash
cargo test --locked -p arkhe-chain -- --test-threads=1
```
