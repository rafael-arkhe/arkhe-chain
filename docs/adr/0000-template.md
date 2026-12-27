---
reversibility: reversible
confidence_p: 0.75
premortem_failure_modes:
  - "Modo de falha concreto assumindo que esta decisão falhou em produção e qual sinal a detecta."
second_order_effects:
  - "Efeito de segunda ordem, deslocamento de incentivos ou externalidade operacional prevista."
steelman_alternative: "Melhor argumento técnico a favor da principal alternativa rejeitada e sob qual premissa ela seria superior."
revisit_trigger: "Métrica objetiva, prazo ou evento verificável que dispara a revisão ou reversão desta decisão."
---

# ADR-XXXX — Título Conciso da Decisão Arquitetural

Status: Proposto
Data: AAAA-MM-DD
Escopo: GLOBAL

> **Valores válidos de `Status:`:** `Proposto` | `Aceito` | `Depreciado` | `Substituído` (se substituído, indicar o ID sucessor, por exemplo `Substituído por ADR-031`).
>
> **Frontmatter YAML obrigatório (`>= ADR-032`):** todo novo ADR deve declarar o bloco YAML acima conforme o contrato fechado [`schemas/adr-decision-record.v1.schema.json`](../../schemas/adr-decision-record.v1.schema.json) (`additionalProperties: false`), validado automaticamente por `scripts/check_architecture.py`.
>
> **Numeração e registro:** todos os novos ADRs são criados diretamente em `docs/adr/` usando o próximo número sequencial livre após o último ADR do Índice Mestre (atualmente `ADR-032`). Consulte [`docs/adr/README.md`](README.md) e registre toda nova entrada na tabela mestra antes de abrir o pull request.

## Contexto

Descreva de forma objetiva o problema arquitetural, as restrições técnicas, os invariantes de segurança ou conformidade (por exemplo, `fail-closed`, `ADR-021`, `pt-BR`) e o estado atual que motivam esta decisão.

## Decisão

Declare de forma clara, normativa e verificável a decisão adotada, especificando limites de autoridade, contratos de interface, componentes envolvidos e o que permanece explicitamente fora de escopo.

## Alternativas Rejeitadas

- **Alternativa A:** motivo técnico, operacional ou de segurança pelo qual foi descartada.
- **Alternativa B:** motivo pelo qual não atende aos invariantes do sistema.

## Consequências

- **Positivas:** ganhos concretos em segurança, manutenibilidade, desempenho ou auditabilidade.
- **Negativas / Riscos:** custos assumidos, dívida técnica controlada ou restrições futuras.
- **Impacto cross-repo:** indicar se exige sincronização com `rafael-arkhe/quadratic-agi` ou outros repositórios da federação.

## Validação e Testes Consumidores

Liste os testes automatizados, guardrails de CI ou comandos determinísticos que falham caso esta decisão seja violada (por exemplo, `python3 scripts/check_architecture.py` ou testes unitários específicos).
