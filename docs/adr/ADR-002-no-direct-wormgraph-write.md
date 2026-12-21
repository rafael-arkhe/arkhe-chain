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

## Consequências

- **Positivas:** garante que toda entrada persistida no `WormGraph` passou por validação determinística de admissão e mantém integridade causal verificável.
- **Negativas:** impõe uma etapa explícita de serialização e admissão entre produtores cognitivos e o committer de evidências.

## Validação e Testes Consumidores

- `scripts/check_architecture.py`: verifica fronteiras de dependência (`dependency_walls`) e segregação entre `cognition/`, `evidence/` e `storage/` declaradas em `config/architecture.json`.
- `python3 -m unittest scripts/tests/test_check_architecture.py -v`
