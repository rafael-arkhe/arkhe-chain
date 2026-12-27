# ADR-003 — Camada de Trabalho É Mediação, Não Autoridade

Status: Aceito
Data: 2026-10-30
Escopo: GLOBAL

## Contexto

Operadores humanos e módulos cognitivos interagem com o sistema por meio de canais de trabalho (`work/`) para compor, enfileirar e transportar intenções (`WorkIntent`). Confundir o canal de transporte com autoridade de decisão permitiria que adaptadores de interface, filas ou integrações externas contornassem a política de governança e o confinamento do kernel.

## Decisão

A camada de trabalho (`work/`) atua exclusivamente como **mediação e transporte**, sem autoridade de autorização:

- Pessoas operadoras e módulos cognitivos podem compor `WorkIntent`.
- Os canais em `work/` transportam e encapsulam essas intenções com identidade canônica (`AKG-CBOR-v1`), mas **não** autorizam execução nem liberam efeitos.
- Apenas o kernel (`kernel/arkhe-kernel`), apoiado pela avaliação de política (`governance/arkhe-governance`), autoriza transições protegidas.

## Alternativas Rejeitadas

- **Permitir aprovação local no canal de trabalho quando a origem for humana:** rejeitada por criar múltiplos pontos de decisão sem garantia uniforme de auditoria e *fail-closed*.
- **Duplicar tipos de identidade de trabalho em cada canal de transporte:** rejeitada por causar deriva de contrato; a autoridade de identidade permanece concentrada em `kernel/arkhe-core`.

## Premissas & Incertezas

- **Premissas verificadas:** canais em `work/` lidam com entradas externas heterogêneas (UI, CLI, filas, webhooks) e devem encapsular `WorkIntent` com identidade canônica `AKG-CBOR-v1` definida em `kernel/arkhe-core`.
- **Incertezas declaradas:** a evolução de fluxos de aprovação humana multi-etapa (como aprovações assíncronas em canais corporativos) pode demandar novos metadados de mediação sem transferir autoridade final para `work/`.

## Tensões / Paradoxos Aceitos

- **Ponto único de autorização vs. ergonomia dos canais de trabalho:** aceitamos que cada canal em `work/` trate rejeições explícitas do kernel em vez de aprovar operações localmente, preservando auditabilidade uniforme e TCB enxuta.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** surgimento de qualquer canal em `work/` capaz de emitir `PolicyVerdict::Allow`, redefinir `work_identity` fora de `kernel/arkhe-core` ou executar efeitos sem passagem pelo portão do kernel.
- **Gatilho de revisão:** violação detectada por `scripts/check_architecture.py` (`work_identity` ou camadas silenciosas) ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core & Canais de Trabalho (`kernel/arkhe-core` e `work/`), com revisão semestral.

## Consequências

- **Positivas:** mantém os canais de trabalho simples, auditáveis e substituíveis, sem ampliar a TCB de autorização.
- **Negativas:** exige que todo novo canal em `work/` encaminhe intenções ao portão do kernel e trate rejeições de forma explícita.

## Validação e Testes Consumidores

- `scripts/check_architecture.py`: valida a autoridade única de `work_identity` (`kernel/arkhe-core`), a proibição de `PolicyVerdict::Allow` em camadas silenciosas e o roteamento exclusivo pelo portão do kernel em `config/architecture.json`.
- `python3 -m unittest scripts/tests/test_check_architecture.py -v`
