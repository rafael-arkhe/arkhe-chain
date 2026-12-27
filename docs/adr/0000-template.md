# ADR-XXXX — Título Conciso da Decisão Arquitetural

Status: Proposto
Data: AAAA-MM-DD
Escopo: GLOBAL
Reversibilidade: 1-way | 2-way

> **Valores válidos de `Status:`:** `Proposto` | `Aceito` | `Depreciado` | `Substituído` (se substituído, indicar o ID sucessor, por exemplo `Substituído por ADR-031`).
>
> **Valores válidos de `Reversibilidade:` (escolha exatamente um):**
> - `1-way` (irreversível ou alto custo de reversão): reverter exige migração destrutiva, quebra de contrato público/on-chain, reemissão de artefatos selados (`ADR-021`) ou esforço superior a 1 sprint.
> - `2-way` (reversível com baixo custo): pode ser revertida de forma segura por *feature flag*, rollback de configuração ou PR isolado, sem perda de dados nem quebra de compatibilidade retroativa.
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

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** liste as restrições físicas, criptográficas, regulatórias ou de sistema verificáveis nas quais a decisão se apoia, separando fatos medidos de hipóteses.
- **Steelman da melhor alternativa rejeitada (anti-viés de confirmação):** apresente a versão mais forte e favorável da principal alternativa descartada e explique em qual cenário ela superaria a opção escolhida.
- **Pre-mortem (3 causas prováveis de falha + probabilidade numérica):** assuma que esta decisão falhou em produção após 6 meses e liste 3 causas prováveis de falha com probabilidade numérica estimada (ex.: `25% — ...`, `15% — ...`, `10% — ...`) e a mitigação correspondente.
- **Efeitos de segunda ordem e incentivos (teoria dos jogos):** descreva impactos indiretos sobre outros times, agentes, operadores ou atacantes racionais, incluindo riscos de exploração de incentivos, acoplamento oculto ou deslocamento de gargalos.
- **Gatilho objetivo de revisão:** defina a métrica, evento ou limite verificável (ex.: SLO violado, aumento de custo, mudança regulatória ou prazo) que obriga a reabertura ou reversão desta decisão.

## Validação e Testes Consumidores

Liste os testes automatizados, guardrails de CI ou comandos determinísticos que falham caso esta decisão seja violada (por exemplo, `python3 scripts/check_architecture.py` ou testes unitários específicos).
