# Histórico de Evidências de Execução (`docs/evidence/`)

Este diretório armazena **artefatos históricos imutáveis de execuções passadas**, benchmarks, trilhas de auditoria, relatórios de smoke tests, ensaios de contenção e registros de CI remoto gerados em momentos específicos do desenvolvimento do `arkhe-chain`.

## Política de Imutabilidade e Idioma

- **Artefatos congelados:** Os relatórios contidos nos subdiretórios de `docs/evidence/` (como `RESULTS.md`, `REPORT.md`, `UNIFIED-REPORT.md`, `PLAN.md` e `BENCHMARK.md`) registram evidências originais de execução e **não devem ser editados nem traduzidos retroativamente**, de modo a preservar a integridade histórica e a rastreabilidade de hashes e logs associados.
- **Governança de CI (`pt-BR`):** Para separar formalmente este arquivo histórico da documentação ativa voltada a colaboradores, `.github/ptbr-guard.json` classifica explicitamente `docs/evidence/**`, os relatórios gerados `docs/audits/**/bundle/report.md` e as edições em inglês `docs/ebook/**/*.en.md` em `docsLanguageIgnoreGlobs`.
- **Documentação ativa:** Toda documentação operacional, de protocolo, arquitetura e auditoria fora desses caminhos históricos é mantida em **português do Brasil (`pt-BR`)**, seguindo o glossário canônico em `rafael-arkhe/arkhe/docs/GLOSSARIO-PT-BR.md`.
- **Novos índices e notas operacionais:** Quando novos guias ou notas explicativas forem adicionados para orientar auditores ou colaboradores, eles devem ser redigidos em `pt-BR`.
