# ADR-009 — Preview por usuário e commit único por instalação

Origem legada: `arkhe-enterprise/specs/adr/ADR-010-onboarding-preview-before-commit.md`.

Data: 2026-10-23. Estado: implementado e testado localmente.

## Decisão

Os previews são **por usuário**, não por organização. Um owner tem no máximo um preview corrente. Gerar outro substitui somente o próprio preview. Previews de outros owners permanecem válidos até expirar ou ocorrer o primeiro commit.

O SHA-256 é compromisso de integridade dos dados normalizados, **não assinatura digital**. A expiração é de quinze minutos. O servidor vincula o preview à identidade da sessão. Nenhum hash fornecido pelo cliente substitui os dados armazenados no servidor.

## Concorrência entre owners

1. A cria P1, B cria P2: ambos existem, vinculados a seus respectivos usuários.
2. B não pode confirmar o hash de P1 usando sua sessão.
3. A e B podem iniciar consulta cadastral simultaneamente, fora da transação SQLite.
4. Após a consulta, cada chamada abre `BEGIN IMMEDIATE` e revalida perfil ausente, usuário, hash, conteúdo e prazo do preview. Mudança ou expiração durante o I/O resulta em 409.
5. O primeiro commit válido grava perfil, evidência cadastral e evento; remove **todos** os previews; efetiva a transação.
6. O segundo recebe **409 — organização já possui perfil imutável**. Não modifica perfil ou auditoria. Uma consulta cadastral eventualmente feita pelo perdedor não cria perfil.

O teste A+B inicia os dois commits com `Promise.all`, exige exatamente um 201 e um 409, verifica ausência de previews, um único evento e integridade da trilha. Outro teste altera o preview enquanto a consulta cadastral está em andamento e exige rollback lógico sem criação do perfil.

## Gate cadastral

Antes do commit, o servidor consulta o endpoint de produção Serpro com OAuth2. Exige mesmo CNPJ, situação ativa (código 2), razão social normalizada coincidente e CNAE principal coincidente. A evidência persistida inclui origem, horário da consulta, campos verificados, hash da resposta e hash do preview. Não persiste token ou a resposta completa.

Sem credenciais, com resposta divergente, erro, timeout ou dados inválidos: **nenhum commit**. Não existe fallback para dígitos verificadores, trial, mock ou declaração não verificada em produção.

Esta opção atende o gate cadastral mínimo do review. **Não prova representação legal, posse de e-CNPJ, assinatura ICP-Brasil ou admissão WormGraph.** O perfil mantém `representation: not-verified`. As chaves dos documentos continuam sendo as contas Ed25519 existentes; CNPJ declarado/consultado não vira identidade de assinatura.

## Alternativas Rejeitadas

- **Preview compartilhado por organização:** rejeitada por permitir que um owner sobrescreva ou confirme o preview em andamento de outro owner sem vínculo explícito à sessão autenticada.
- **Fallback para validação sintática de dígitos verificadores de CNPJ ou modo *trial*/*mock* em produção:** rejeitada por violar o requisito *fail-closed* do gate cadastral quando o endpoint Serpro está indisponível ou sem credenciais.
- **Executar a consulta cadastral Serpro dentro da transação SQLite `BEGIN IMMEDIATE`:** rejeitada por manter lock de escrita durante I/O de rede externo.

## Premissas & Incertezas

- **Premissas verificadas:** `BEGIN IMMEDIATE` com revalidação de perfil ausente, sessão, hash e expiração de 15 minutos garante exatamente um commit (`201`) e rejeição (`409`) sob concorrência `Promise.all` nos testes de `enterprise.test.mjs`.
- **Incertezas declaradas:** o gate cadastral via Serpro confirma apenas situação cadastral ativa (`código 2`), razão social e CNAE, mas não prova representação legal nem posse de e-CNPJ (`representation: not-verified`); indisponibilidade prolongada da API Serpro bloqueia novos onboardings.

## Tensões / Paradoxos Aceitos

- **Bloqueio *fail-closed* de onboarding vs. disponibilidade imediata:** aceitamos impedir o commit de instalação quando a API Serpro falha ou retorna divergência em vez de aceitar declarações autodeclaradas sem evidência cadastral externa.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** criação duplicada de perfil organizacional sob concorrência, confirmação de preview por sessão de outro usuário, ou commit realizado sem resposta válida do endpoint Serpro em produção.
- **Gatilho de revisão:** introdução de comprovação de representação legal via e-CNPJ / ICP-Brasil (`ADR-010`), migração do storage de onboarding fora de SQLite, ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura Enterprise & Onboarding (`apps/arkhe-intra`), com revisão semestral.

## Evidência

Fonte: `apps/arkhe-intra/lib/enterprise.mjs` e `enterprise-cnpj.mjs`.
Teste: `apps/arkhe-intra/tests/enterprise.test.mjs`.
