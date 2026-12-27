# ADR-XXXX — Título Conciso da Decisão Arquitetural

Status: Proposto
Data: AAAA-MM-DD
Escopo: GLOBAL
Reversibilidade: 1-way | 2-way

> **Valores válidos de `Status:`:** `Proposto` | `Aceito` | `Depreciado` | `Substituído` (se substituído, indicar o ID sucessor, por exemplo `Substituído por ADR-031`).
>
> **Valores válidos de `Reversibilidade:`:**
> - `1-way` (*porta de mão única*): decisão irreversível ou com custo elevado de reversão (por exemplo, alterações de formato criptográfico, migrações destrutivas de schema, quebra de ABI/contrato on-chain ou protocolo público). Exige análise rigorosa antes da aprovação.
> - `2-way` (*porta de mão dupla*): decisão reversível com baixo custo operacional (por exemplo, ajuste de configuração, *feature flag*, refatoração interna sem quebra de contrato externo).
>
> **Numeração e registro:** todos os novos ADRs são criados diretamente em `docs/adr/` usando o próximo número sequencial livre após o último ADR do Índice Mestre (atualmente `ADR-032`). Consulte [`docs/adr/README.md`](README.md) e registre toda nova entrada na tabela mestra antes de abrir o pull request.

## Contexto

Descreva de forma objetiva o problema arquitetural, as restrições técnicas, os invariantes de segurança ou conformidade (por exemplo, `fail-closed`, `ADR-021`, `pt-BR`) e o estado atual que motivam esta decisão.

## Decisão

Declare de forma clara, normativa e verificável a decisão adotada, especificando limites de autoridade, contratos de interface, componentes envolvidos e o que permanece explicitamente fora de escopo.

## Alternativas Rejeitadas

- **Alternativa A:** motivo técnico, operacional ou de segurança pelo qual foi descartada.
- **Alternativa B:** motivo pelo qual não atende aos invariantes do sistema.

## Premissas & Incertezas

- **Premissas verificadas:** fatos, benchmarks ou contratos já comprovados sobre os quais esta decisão se apoia.
- **Incertezas declaradas:** hipóteses não verificadas, lacunas de evidência empírica ou dependências externas cuja variação pode alterar a decisão.

## Tensões / Paradoxos Aceitos

- **Trade-off principal:** declare explicitamente qual propriedade é priorizada sobre qual outra (por exemplo, segurança *fail-closed* vs. latência ou conveniência operacional) e por que essa tensão é aceita conscientemente.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** condição empírica, falha de invariante ou evidência que invalida a hipótese central desta decisão.
- **Gatilho de revisão:** métrica mensurável, limite de SLO, evento de segurança ou marco temporal (`AAAA-MM-DD`) que obriga a reavaliar ou substituir este ADR.

## Responsável pela Revisão

- **Papel / Equipe responsável:** indique o papel ou grupo responsável pela reavaliação periódica (por exemplo, `Arquitetura Core & Segurança`) e a cadência mínima de revisão (por exemplo, `semestral` ou `por marco de release`).

## Consequências

- **Positivas:** ganhos concretos em segurança, manutenibilidade, desempenho ou auditabilidade.
- **Negativas / Riscos:** custos assumidos, dívida técnica controlada ou restrições futuras.
- **Impacto cross-repo:** indicar se exige sincronização com `rafael-arkhe/quadratic-agi` ou outros repositórios da federação.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** liste as restrições fundamentais (físicas, criptográficas, de consenso, latência ou conformidade) sobre as quais esta decisão se apoia, separando fatos verificados de hipóteses.
- **Steelman da melhor alternativa rejeitada (anti-viés de confirmação):** apresente o argumento mais forte possível a favor da principal alternativa descartada e explique em qual cenário ela venceria a opção escolhida.
- **Pre-mortem (inversão — assuma que esta decisão falhou em 12 meses):**
  1. **Causa provável 1** (probabilidade estimada: `XX%`): mecanismo de falha e mitigação preventiva.
  2. **Causa provável 2** (probabilidade estimada: `XX%`): mecanismo de falha e mitigação preventiva.
  3. **Causa provável 3** (probabilidade estimada: `XX%`): mecanismo de falha e mitigação preventiva.
- **Efeitos de segunda ordem e incentivos (teoria dos jogos):** descreva como operadores, agentes, desenvolvedores ou adversários podem adaptar seu comportamento em resposta a esta decisão (efeitos colaterais não intencionais ou vetores de exploração de incentivos).
- **Gatilho objetivo de revisão:** métrica mensurável, limite de SLO, evento de segurança ou marco temporal que obriga a reavaliar ou substituir este ADR.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

Avalie de forma objetiva e auditável a exposição desta decisão a riscos geopolíticos, restrições institucionais e assimetrias de poder (use `Não aplicável — <justificativa objetiva>` quando uma dimensão não incidir diretamente):

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Jurisdições, órgãos reguladores e normas potencialmente conflitantes (ex.: LGPD, GDPR, regimes financeiros/PKI). | Ordens judiciais extraterritoriais, revogação unilateral ou exigência legal incompatível com invariantes técnicos. | Segregação de domínio, *fail-closed*, portabilidade de provas ou limite explicitamente documentado. |
| **Adversários Estatais e Captura Institucional** | Atores estatais, operadores dominantes, validadores ou consórcios capazes de coerção ou captura de governança. | Coerção de mantenedores/relayers, captura de quórum, censura de transações ou comprometimento de raízes de confiança. | Descentralização de verificação, ausência de autoridade unilateral, rotação/revogação auditável. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Regimes de sanções, controles criptográficos/hardware (ex.: TEE/HSM, npm/crates) e pontos de estrangulamento de fornecedores. | Bloqueio de acesso a hardware/SDK proprietário, embargo de criptografia ou comprometimento upstream. | Padrões abertos (ex.: FIPS 204), fixação por digest/lockfile, independência de fabricante (*vendor-neutral*). |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Dependência de trajetória (*path dependence*), assimetrias centro-periferia e distribuição de poder econômico/institucional. | Aprisionamento (*lock-in*) em infraestruturas hegemônicas, exclusão de participantes periféricos ou erosão de legitimidade. | Interoperabilidade verificável, baixo custo de verificação independente e separação clara de poderes. |

## Validação e Testes Consumidores

Liste os testes automatizados, guardrails de CI ou comandos determinísticos que falham caso esta decisão seja violada (por exemplo, `python3 scripts/check_architecture.py` ou testes unitários específicos).
