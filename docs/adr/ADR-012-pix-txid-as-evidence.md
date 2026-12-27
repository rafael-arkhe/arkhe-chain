# ADR-012 — Pix `txid` e E2E como evidência

Status: Aceito
Data: 2026-10-30
Escopo: GLOBAL (Pix)
Reversibilidade: 2-way

Origem legada: `integration/arkhe-pix/docs/adr/ADR-002-pix-txid-as-evidence.md`.

## Contexto

Os identificadores `EndToEndId` (E2E) e `txid` da especificação API Pix do Banco Central do Brasil (v2.10.0) são amplamente usados para correlacionar cobranças e transferências. Sem validação sintática estrita e qualificação epistêmica, strings arbitrárias poderiam ser aceitas como evidência de transação ou confundidas com prova de existência no arranjo Pix.

## Decisão

Validar `EndToEndId` (E2E) e `txid` estritamente como **evidência sintática e referencial**, nunca como prova de pagamento:

- `E2E` é validado como referência sintática de 32 caracteres ASCII alfanuméricos conforme a especificação API Pix BCB 2.10.0 (`https://github.com/bacen/pix-api/blob/2.10.0/openapi.yaml`).
- `txid` local segue o formato de cobrança entre 26 e 35 caracteres alfanuméricos.
- Nenhum identificador (`E2E` ou `txid`) prova existência, unicidade ou estado de pagamento sem confirmação de fonte autenticada.

## Alternativas Rejeitadas

- **Aceitar strings livres sem validação sintática:** rejeitada porque facilita injeção de identificadores malformados, dificulta auditoria determinística e quebra compatibilidade com o contrato OpenAPI do BCB.
- **Usar formato válido de `E2E`/`txid` como evidência suficiente de unicidade ou pagamento:** rejeitada porque qualquer agente pode gerar sintaticamente um identificador válido de 32 caracteres sem realizar transação real.

## Premissas & Incertezas

- **Premissas verificadas:** o contrato OpenAPI da API Pix BCB v2.10.0 define comprimentos e alfabeto exatos para `E2E` (32 ASCII alfanuméricos) e `txid` de cobrança (26–35 caracteres).
- **Incertezas declaradas:** revisões futuras da especificação do BCB podem introduzir novos prefixos, formatos de cobrança com vencimento ou extensões de tamanho para `txid`.

## Tensões / Paradoxos Aceitos

- **Validação sintática rigorosa vs. resiliência a mudanças externas do BCB:** rejeitar formatos fora do padrão 2.10.0 em modo *fail-closed* evita falsos positivos hoje, mas exige atualização coordenada caso o BCB evolua o schema.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** publicação de nova versão da API Pix do BCB que invalide o comprimento 32 para `E2E` ou a faixa 26–35 para `txid` em transações legítimas.
- **Gatilho de revisão:** atualização oficial da especificação `bacen/pix-api` acima da v2.10.0 ou revisão periódica em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura de Integrações Financeiras (`arkhe-pix`), com revisão semestral ou a cada release major da API Pix do BCB.

## Consequências

- **Positivas:** garante normalização determinística de identificadores Pix e previne interpretação enganosa de identificadores sintáticos como liquidação.
- **Negativas / Riscos:** exige acompanhamento periódico de alterações na especificação OpenAPI do BCB.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** conformidade sintática é condição necessária para correlação, mas nunca condição suficiente para verdade financeira.
- **Steelman da melhor alternativa rejeitada:** aceitar formatos relaxados evitaria quebrar clientes legados com `txid` fora da faixa 26–35, mas degradaria a integridade dos filtros de evidência.
- **Pre-mortem:** (1) BCB alterar regra de `txid` em cobranças específicas e gerar rejeição *fail-closed* (30%); (2) consumidor indexar `txid` assumindo unicidade global sem PSP (25%); (3) colisão entre `txid` de ambientes sandbox e produção (20%).
- **Efeitos de segunda ordem:** força integradores a acoplarem evidência de fonte autenticada quando precisarem de prova de pagamento.
- **Gatilho objetivo de revisão:** divergência detectada contra o OpenAPI vigente do BCB.

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
