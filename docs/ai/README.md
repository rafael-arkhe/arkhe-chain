# Documentação da Camada Cognitiva e Assistiva (`docs/ai/`)

Índice canônico das especificações, contratos determinísticos e limites constitucionais da camada cognitiva do **Arkhe** (`cognition/`).

## Princípios Constitucionais (`ADR-001` e `ADR-002`)

- Módulos em [`cognition/`](../../cognition/) operam exclusivamente como produtores de propostas não assinadas (`authority: false`), sem acesso a `SigningKey` e sem escrita direta no `WormGraph`.
- Contratos executáveis e avaliações residem em:
  - [`docs/CAPABILITY-EVALUATION.md`](../CAPABILITY-EVALUATION.md)
  - [`docs/contracts/SOFTSPACE2-CORE-CONTRACT.md`](../contracts/SOFTSPACE2-CORE-CONTRACT.md)
  - [`cognition/arkhe-safety/`](../../cognition/arkhe-safety/) (`GAP-H83-0001`)
