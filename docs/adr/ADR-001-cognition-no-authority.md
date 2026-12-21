# ADR-001 — Cognição sem Autoridade de Transição Protegida

Status: Aceito
Data: 2026-10-30
Escopo: GLOBAL

## Contexto

Na arquitetura do Arkhe, a camada cognitiva (`cognition/`) executa inferência, planejamento e composição de propostas sobre modelos probabilísticos que não pertencem à Trusted Computing Base (TCB) determinística. Caso módulos cognitivos pudessem autorizar transições protegidas ou liberar efeitos externos diretamente, uma falha de raciocínio ou injeção de prompt comprometeria os invariantes de contenção do kernel.

## Decisão

A camada de cognição **não possui autoridade de transição protegida**:

- `cognition/` produz apenas artefatos declarativos e registros de execução (`WorkerExecutionRecord` / intenções propostas), sem poder emitir autorização (`PolicyVerdict::Allow`) nem assinar recibos finais.
- Toda autorização de transição protegida e liberação de efeito externo ocorre exclusivamente por meio do confinamento determinístico do kernel (`kernel/arkhe-kernel` e barreira mediada `barrier -> world`).

## Alternativas Rejeitadas

- **Permitir que agentes cognitivos aprovem transições de baixo risco diretamente:** rejeitada por introduzir autoridade implícita fora da TCB e quebrar o princípio *fail-closed* do portão único.
- **Delegar chaves de assinatura a produtores cognitivos:** rejeitada por impossibilitar separação verificável entre proposta não confiável e decisão autorizada.

## Consequências

- **Positivas:** preserva fronteira clara entre geração probabilística e autorização determinística, reduzindo a superfície de ataque da TCB.
- **Negativas:** exige passagem explícita de propostas da camada cognitiva pelo kernel e pela barreira mediada antes de qualquer efeito no mundo externo.

## Validação e Testes Consumidores

- `scripts/check_architecture.py`: valida barreiras de dependência (`dependency_walls`), ausência de chaves de assinatura em produtores (`unsigned_producers`), proibição de `PolicyVerdict::Allow` em camadas silenciosas e unicidade da aresta `barrier -> world` em `config/architecture.json`.
- `python3 -m unittest scripts/tests/test_check_architecture.py -v`
