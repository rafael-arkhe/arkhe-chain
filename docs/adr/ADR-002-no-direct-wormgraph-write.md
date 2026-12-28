# ADR-002 — Cognição Não Pode Gravar Diretamente no WormGraph

Status: Aceito
Data: 2026-10-30
Escopo: GLOBAL

## Contexto

O `WormGraph` constitui o substrato causal append-only de evidências verificáveis do Arkhe (`VERIF-0003`). Se componentes da camada cognitiva (`cognition/`) pudessem anexar nós ou envelopes diretamente ao `WormGraph`, evidências não validadas ou forjadas poderiam contaminar a cadeia de custódia criptográfica e distorcer auditorias posteriores.

## Decisão

A camada cognitiva **não pode gravar diretamente no `WormGraph`**:

- Somente os caminhos canônicos de admissão e commit de evidências (`evidence/`) podem anexar `EvidenceEnvelope` previamente verificado ao `WormGraph`.
- Consumidores e adaptadores (incluindo futuros conectores de nuvem descritos em `GLOBAL-019`) devem submeter propostas de evidência ao pipeline de admissão existente, nunca escrevendo diretamente no substrato causal.

## Alternativas Rejeitadas

- **Escrita direta pela cognição com validação assíncrona posterior:** rejeitada por permitir poluição irreversível do log append-only antes da verificação de integridade.
- **Tabela ou grafo paralelo exclusivo para a cognição:** rejeitada por fragmentar a fonte única de verdade de evidências e criar risco de divergência normativa.

## Premissas & Incertezas

- **Premissas verificadas:** o `WormGraph` é *append-only* (`VERIF-0003`) e não admite remoção retroativa de nós contaminados sem quebrar a cadeia causal; o pipeline em `evidence/` impõe validação determinística antes do commit.
- **Incertezas declaradas:** o volume de propostas de evidência emitidas por agentes autônomos e adaptadores de nuvem (`ADR-019`) pode exigir *backpressure* ou compactação de rascunhos fora do `WormGraph` antes da admissão.

## Tensões / Paradoxos Aceitos

- **Integridade causal imutável vs. simplicidade de escrita:** aceitamos uma etapa explícita de serialização e admissão entre `cognition/` e `storage/` para impedir que entradas não verificadas contaminem irreversivelmente o substrato causal.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** detecção de dependência direta ou gravação no `WormGraph` originada de `cognition/` ou adaptadores externos contornando `evidence/`, ou evidência de gargalo estrutural no committer que inviabilize o SLO de admissão sob carga real.
- **Gatilho de revisão:** falha nos guardas de fronteira de `scripts/check_architecture.py` (`dependency_walls`) ou revisão semestral em `2027-06-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura de Evidências & Substrato Causal (`evidence/` e `storage/`), com revisão semestral.

## Consequências

- **Positivas:** garante que toda entrada persistida no `WormGraph` passou por validação determinística de admissão e mantém integridade causal verificável.
- **Negativas:** impõe uma etapa explícita de serialização e admissão entre produtores cognitivos e o committer de evidências.

## Validação e Testes Consumidores

- `scripts/check_architecture.py`: verifica fronteiras de dependência (`dependency_walls`) e segregação entre `cognition/`, `evidence/` e `storage/` declaradas em `config/architecture.json`.
- `python3 -m unittest scripts/tests/test_check_architecture.py -v`
