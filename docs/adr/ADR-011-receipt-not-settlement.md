# ADR-011 — Recibo não é liquidação

Status: Aceito
Data: 2026-10-30
Escopo: GLOBAL (Pix)
Reversibilidade: 2-way

Origem legada: `integration/arkhe-pix/docs/adr/ADR-001-receipt-not-settlement.md`.

## Contexto

Na integração `arkhe-pix`, recibos assinados digitalmente registram eventos e declarações emitidas por um participante ou integrador. Sem uma fronteira semântica explícita, consumidores a jusante podem confundir uma assinatura criptográfica válida com comprovação bancária de liquidação financeira no arranjo Pix do Banco Central do Brasil (BCB).

## Decisão

Uma assinatura criptográfica válida em um recibo `arkhe-pix` constitui apenas resultado sintético qualificado de autenticidade do emissor, **nunca** prova de liquidação financeira.

- Liquidação, horário efetivo e montante transferido são afirmações declaratórias do emissor; nenhuma chamada a PSP ou ao SPI/DICT do BCB confirma esses dados no escopo atual.
- O stub existente não representa um cliente BCB funcional.
- Pix Automático e confirmação de liquidação permanecem explicitamente fora do escopo do produto.

## Alternativas Rejeitadas

- **Tratar assinatura válida do emissor como prova de liquidação:** rejeitada porque viola a separação epistêmica entre autenticidade de mensagem e liquidação em câmara de compensação (SPI/BCB), abrindo vetor de fraude por recibo autoassinado sem transferência real.
- **Embutir integração direta com PSP/BCB no módulo de recibos:** rejeitada por exigir homologação regulatória, credenciais mTLS ICP-Brasil e gestão de liquidação fora do escopo de verificação de evidências do `arkhe-chain`.

## Premissas & Incertezas

- **Premissas verificadas:** a assinatura Ed25519 valida integridade e origem do payload assinado, mas não possui vínculo criptográfico com o livro-razão do SPI do BCB.
- **Incertezas declaradas:** integrações futuras com PSPs homologados ou extratos assinados via Open Finance podem fornecer atestação externa de liquidação com semântica distinta.

## Tensões / Paradoxos Aceitos

- **Clareza epistêmica vs. conveniência comercial:** recusar classificar recibos assinados como "pagamento liquidado" reduz a atratividade de demonstrações simplistas, mas evita falsa garantia jurídica e financeira (disciplina *fail-closed*).

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** existência de fonte autenticada e auditável de liquidação emitida diretamente por PSP participante do SPI com prova criptográfica verificável offline.
- **Gatilho de revisão:** decisão formal de produto para homologar adaptador de consulta a PSP/Open Finance ou revisão periódica em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura de Integrações Financeiras & Segurança (`arkhe-pix`), com revisão semestral.

## Consequências

- **Positivas:** elimina ambiguidade jurídica e técnica sobre o valor probatório dos recibos Pix; mantém o verificador desacoplado de credenciais bancárias.
- **Negativas / Riscos:** consumidores que necessitem confirmar liquidação real precisam consultar seu PSP fora do fluxo de verificação de recibo.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** prova criptográfica prova apenas o que a chave signatária tem autoridade para atestar.
- **Steelman da melhor alternativa rejeitada:** integrar um PSP sandbox traria feedback de liquidação ponta a ponta, mas exigiria credenciais, SLA externo e responsabilidade regulatória incompatíveis com o kernel verificador.
- **Pre-mortem:** (1) UI exibir selo verde genérico levando usuário a crer em liquidação (35%); (2) integrador reutilizar recibo como gatilho de liberação de mercadoria (30%); (3) mudança regulatória do BCB alterar campos de comprovante (15%).
- **Efeitos de segunda ordem:** incentiva interfaces explícitas que distinguem "recibo autenticado" de "liquidação confirmada".
- **Gatilho objetivo de revisão:** qualquer proposta de adicionar cliente PSP real ou suporte a Pix Automático.

## Validação e Testes Consumidores

- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
