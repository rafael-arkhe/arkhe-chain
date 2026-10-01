# Especificação de Interface e Design do Arkhe OS

O **Arkhe OS** adota o Português do Brasil (**PT-BR**) como idioma oficial em sua documentação de UI/UX, mantendo rigores auditáveis de design verificável. A arquitetura de interface é estruturada em seis superfícies (Web Dashboard, Mobile Monitor, CLI, MCP Server, Installer, Recovery Mode) onde cada estado visual possui semântica honesta e fail-closed indiscutível.

A especificação completa está dividida em documentos modulares e auditáveis no diretório `docs/ui-ux/`:

---

## Índice da Arquitetura UI/UX

1. [**`00-contexto.md`**](./ui-ux/00-contexto.md) — O sistema, camadas expostas, enum de 6 estados canônicos, invariantes visíveis e perfis de usuário (Operador, Auditor, Desenvolvedor).
2. [**`01-tokens.md`**](./ui-ux/01-tokens.md) — Paleta de 12 cores fixas, regras semânticas (cor + símbolo), tipografia (Inter e JetBrains Mono), escala de espaçamento de 4px e tempos de motion.
3. [**`02-componentes.md`**](./ui-ux/02-componentes.md) — Inventário dos 10 componentes essenciais (`<StatusBadge>`, `<GateRow>`, `<InvariantCell>`, `<WormEvent>`, `<CostPreview>`, `<PromptField>`, `<HashChip>`, `<ScopeIndicator>`, `<AnchorStatus>`, `<ExitCodeHint>`) com props, estados e exemplos de uso.
4. [**`03-web.md`**](./ui-ux/03-web.md) — Especificação técnica das 7 telas da Web Dashboard (S1 Visão Geral, S2 Artefatos, S3 Verificação, S4 WormGraph, S5 Invariantes, S6 Inferência, S7 Governança) com wireframes em ASCII e descrições estritas.
5. [**`04-mobile.md`**](./ui-ux/04-mobile.md) — Especificação das 4 telas do Mobile Monitor (M1 Estado, M2 Artefatos Recentes, M3 Alertas Críticos, M4 Ações Rápidas) em modo de monitoramento.
6. [**`05-cli.md`**](./ui-ux/05-cli.md) — Contrato de interface da CLI (6 comandos: `status`, `verify`, `infer`, `worm`, `invariants`, `doctor`) com saídas formatadas para humanos e `--json`.
7. [**`06-fluxos.md`**](./ui-ux/06-fluxos.md) — Os 5 fluxos de interação fundamentais com no máximo 5 passos cada e diagramas ASCII.
8. [**`07-falsificadores.md`**](./ui-ux/07-falsificadores.md) — Tabela de falsificadores de design (`INV-DESIGN-01` a `INV-DESIGN-10`) que determinam a validade da especificação de UI/UX.

---

## Princípios Fundamentais

### 1. Estados Canônicos Unificados
Os seis estados do enum `ArkheStatus` são os únicos válidos em qualquer superfície:
- `Verified` (✓ Verde)
- `Partial` (⚠ Amarelo)
- `Failed` (✗ Vermelho)
- `Nonexistent` (○ Cinza)
- `Pending` (◐ Azul)
- `Blocked` (🔒 Roxo)

### 2. Divulgação Progressiva
1. **Colapsado (default):** Veredicto principal e resumo.
2. **Expandido (1 clique):** Detalhes operacionais e de alto sinal.
3. **Forense (2 cliques):** Hashes completos, provas Merkle e payloads do WormGraph.

### 3. Fail-Closed Visual
Nenhuma etapa de verificação não executada pode aparecer como aprovada (`✓`). Etapas stub ou ausentes devem obrigatoriamente exibir `Nonexistent` ou `Blocked`.
